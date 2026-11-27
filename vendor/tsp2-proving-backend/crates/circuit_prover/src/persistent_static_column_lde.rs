use std::error::Error;
use std::fmt;

use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit,
};
use stwo::core::fields::m31::BaseField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::poly::utils::domain_line_twiddles_from_tree;
use stwo::core::utils::bit_reverse_index;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::m31::N_LANES;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation};
use stwo::prover::poly::twiddles::TwiddleTree;

const MIN_SIMD_FFT_LOG_SIZE: u32 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticColumnLdeMemoryPlan {
    pub coefficient_bytes: usize,
    pub fft_block_bytes: usize,
    pub forward_block_twiddle_bytes: usize,
    pub shared_twiddle_bytes: usize,
    pub working_bytes: usize,
}

#[derive(Debug)]
pub enum StaticColumnLdeError {
    Cache(PersistentPreprocessedCacheError),
    Layout(&'static str),
    MemoryLimit { required: usize, maximum: usize },
}

impl fmt::Display for StaticColumnLdeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Layout(reason) => write!(formatter, "invalid static column LDE: {reason}"),
            Self::MemoryLimit { required, maximum } => write!(
                formatter,
                "static column LDE needs {required} working bytes, exceeding limit {maximum}"
            ),
        }
    }
}

impl Error for StaticColumnLdeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cache(error) => Some(error),
            Self::Layout(_) | Self::MemoryLimit { .. } => None,
        }
    }
}

impl From<PersistentPreprocessedCacheError> for StaticColumnLdeError {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}

pub(super) struct StaticColumnLdeRows<'cache, 'twiddles> {
    cache: &'cache PersistentPreprocessedCircuit,
    config: PcsConfig,
    twiddles: &'twiddles TwiddleTree<SimdBackend>,
    next_column: usize,
    next_row: usize,
    coefficients: Option<CircleCoefficients<SimdBackend>>,
    block: Option<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    current_block: usize,
}

impl<'cache, 'twiddles> StaticColumnLdeRows<'cache, 'twiddles> {
    pub(super) fn new(
        cache: &'cache PersistentPreprocessedCircuit,
        config: PcsConfig,
        twiddles: &'twiddles TwiddleTree<SimdBackend>,
        maximum_working_bytes: usize,
    ) -> Result<Self, StaticColumnLdeError> {
        for column in &cache.metadata().columns {
            let source_log_size = column.len.ilog2();
            let lde_log_size = source_log_size
                .checked_add(config.fri_config.log_blowup_factor)
                .ok_or(StaticColumnLdeError::Layout("LDE size overflows"))?;
            let domain = CanonicCoset::new(lde_log_size).circle_domain();
            if !domain.half_coset.is_doubling_of(twiddles.root_coset) {
                return Err(StaticColumnLdeError::Layout(
                    "shared twiddles do not cover the canonical LDE domain",
                ));
            }
            let plan = memory_plan(source_log_size, twiddles)?;
            if plan.working_bytes > maximum_working_bytes {
                return Err(StaticColumnLdeError::MemoryLimit {
                    required: plan.working_bytes,
                    maximum: maximum_working_bytes,
                });
            }
        }
        Ok(Self {
            cache,
            config,
            twiddles,
            next_column: 0,
            next_row: 0,
            coefficients: None,
            block: None,
            current_block: usize::MAX,
        })
    }

    pub(super) fn value_at(
        &mut self,
        column: usize,
        row: usize,
    ) -> Result<BaseField, StaticColumnLdeError> {
        if column != self.next_column || row != self.next_row {
            return Err(StaticColumnLdeError::Layout(
                "LDE producer must visit complete columns in order",
            ));
        }
        let metadata = self
            .cache
            .metadata()
            .columns
            .get(column)
            .ok_or(StaticColumnLdeError::Layout("LDE producer requested an unknown column"))?;
        let source_log_size = metadata.len.ilog2();
        let source_rows = metadata.len;
        if self.coefficients.is_none() {
            let mut values = BaseColumn::zeros(source_rows);
            let mut next_offset = 0;
            let mut malformed = false;
            self.cache.visit_verified_column_chunks(&metadata.id, |offset, chunk| {
                let Some(end) = offset.checked_add(chunk.len()) else {
                    malformed = true;
                    return;
                };
                if offset != next_offset || end > source_rows {
                    malformed = true;
                    return;
                }
                for (destination, value) in values.as_mut_slice()[offset..end].iter_mut().zip(chunk)
                {
                    *destination = BaseField::from(*value);
                }
                next_offset = end;
            })?;
            if malformed || next_offset != source_rows {
                return Err(StaticColumnLdeError::Layout(
                    "verified cache column did not fill its canonical trace domain",
                ));
            }
            self.coefficients = Some(
                CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                    CanonicCoset::new(source_log_size).circle_domain(),
                    values,
                )
                .interpolate_with_twiddles(self.twiddles),
            );
        }

        let block_index = row / source_rows;
        if self.current_block != block_index {
            self.block = None;
            self.block = Some(evaluate_lde_block(
                self.coefficients.as_ref().expect("the verified column was interpolated"),
                self.config.fri_config.log_blowup_factor,
                self.twiddles,
                block_index,
            )?);
            self.current_block = block_index;
        }
        let value =
            self.block.as_ref().expect("the current LDE block exists").values.at(row % source_rows);
        self.next_row += 1;
        if self.next_row == source_rows << self.config.fri_config.log_blowup_factor {
            self.coefficients = None;
            self.block = None;
            self.current_block = usize::MAX;
            self.next_row = 0;
            self.next_column += 1;
        }
        Ok(value)
    }
}

pub(crate) fn evaluate_lde_block(
    coefficients: &CircleCoefficients<SimdBackend>,
    log_blowup_factor: u32,
    shared_twiddles: &TwiddleTree<SimdBackend>,
    block_index: usize,
) -> Result<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>, StaticColumnLdeError> {
    let block_count = 1_usize
        .checked_shl(log_blowup_factor)
        .ok_or(StaticColumnLdeError::Layout("FFT block count overflows"))?;
    if block_index >= block_count {
        return Err(StaticColumnLdeError::Layout("FFT block is outside the canonical LDE domain"));
    }
    let source_log_size = coefficients.log_size();
    let lde_domain = CanonicCoset::new(source_log_size + log_blowup_factor).circle_domain();
    let (subdomain, shifts) = lde_domain.split(log_blowup_factor);
    let shift_index = bit_reverse_index(block_index, log_blowup_factor);
    let shift = shifts
        .get(shift_index)
        .ok_or(StaticColumnLdeError::Layout("FFT block is outside the canonical LDE domain"))?;
    let block_domain = subdomain.shift(*shift);
    let block_twiddles = {
        if source_log_size < MIN_SIMD_FFT_LOG_SIZE {
            // The existing SIMD implementation uses its CPU FFT for these domains.
            TwiddleTree { root_coset: block_domain.half_coset, twiddles: vec![], itwiddles: vec![] }
        } else {
            let layers = domain_line_twiddles_from_tree(lde_domain, &shared_twiddles.twiddles);
            let mut twiddles = Vec::with_capacity(1 << (source_log_size - 1));
            for (layer, values) in layers.iter().take((source_log_size - 1) as usize).enumerate() {
                let length = 1 << (source_log_size - 2 - layer as u32);
                let start = block_index * length;
                let end = start + length;
                let values = values.get(start..end).ok_or(StaticColumnLdeError::Layout(
                    "shared FFT layer does not cover the selected LDE block",
                ))?;
                twiddles.extend_from_slice(values);
            }
            twiddles.push(0);
            TwiddleTree { root_coset: block_domain.half_coset, twiddles, itwiddles: vec![] }
        }
    };
    Ok(coefficients.evaluate_with_twiddles(block_domain, &block_twiddles))
}

pub fn static_column_lde_memory_plan(
    source_log_size: u32,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<StaticColumnLdeMemoryPlan, StaticColumnLdeError> {
    memory_plan(source_log_size, twiddles)
}

fn memory_plan(
    source_log_size: u32,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<StaticColumnLdeMemoryPlan, StaticColumnLdeError> {
    let rows = 1_usize
        .checked_shl(source_log_size)
        .ok_or(StaticColumnLdeError::Layout("static column allocation length overflows"))?;
    let coefficient_bytes = rows
        .max(N_LANES)
        .checked_mul(4)
        .ok_or(StaticColumnLdeError::Layout("static coefficient allocation size overflows"))?;
    let forward_block_twiddle_bytes = if source_log_size < MIN_SIMD_FFT_LOG_SIZE {
        0
    } else {
        rows.checked_mul(2).ok_or(StaticColumnLdeError::Layout(
            "static forward twiddle allocation size overflows",
        ))?
    };
    let shared_twiddle_bytes = twiddles
        .twiddles
        .len()
        .checked_add(twiddles.itwiddles.len())
        .and_then(|length| length.checked_mul(4))
        .ok_or(StaticColumnLdeError::Layout("shared twiddle allocation size overflows"))?;
    let working_bytes = coefficient_bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(forward_block_twiddle_bytes))
        .and_then(|bytes| bytes.checked_add(shared_twiddle_bytes))
        .and_then(|bytes| bytes.checked_add(64 * 1024))
        .ok_or(StaticColumnLdeError::Layout("static LDE working size overflows"))?;
    Ok(StaticColumnLdeMemoryPlan {
        coefficient_bytes,
        fft_block_bytes: coefficient_bytes,
        forward_block_twiddle_bytes,
        shared_twiddle_bytes,
        working_bytes,
    })
}

#[cfg(test)]
mod tests {
    use circuit_common::preprocessed::{
        PersistentPreprocessedCacheMetadata, PersistentPreprocessedColumnMetadata,
    };
    use stwo::core::fields::m31::M31;
    use stwo::core::fri::FriConfig;
    use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
    use stwo::prover::CommitmentTreeProver;
    use stwo::prover::mempool::BaseColumnPool;
    use stwo::prover::poly::circle::PolyOps;
    use stwo::prover::vcs_lifted::persistent::PersistentMerkleTreeError;
    use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

    use super::super::PersistentPreprocessedPcsTree;
    use super::*;

    fn scratch() -> tempfile::TempDir {
        let parent = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        std::fs::create_dir_all(&parent).unwrap();
        tempfile::Builder::new().prefix("static-column-lde-").tempdir_in(parent).unwrap()
    }

    #[test]
    fn blockwise_lde_matches_existing_fft_order_for_nonuniform_domains() {
        for blowup in [1, 2] {
            let twiddles =
                SimdBackend::precompute_twiddles(CanonicCoset::new(11 + blowup).half_coset());
            for log_size in [1, 2, 4, 5, 7, 9, 11] {
                let values = (0..1_u32 << log_size)
                    .map(|index| M31::from(index.wrapping_mul(97).wrapping_add(19)))
                    .collect();
                let coefficients =
                    CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                        CanonicCoset::new(log_size).circle_domain(),
                        values,
                    )
                    .interpolate_with_twiddles(&twiddles);
                let expected = coefficients.evaluate_with_twiddles(
                    CanonicCoset::new(log_size + blowup).circle_domain(),
                    &twiddles,
                );
                for block_index in 0..1 << blowup {
                    let block =
                        evaluate_lde_block(&coefficients, blowup, &twiddles, block_index).unwrap();
                    let offset = block_index << log_size;
                    for row in 0..1 << log_size {
                        assert_eq!(
                            block.values.at(row),
                            expected.values.at(offset + row),
                            "blowup={blowup} source_log={log_size} block={block_index} row={row}",
                        );
                    }
                }
                assert!(evaluate_lde_block(&coefficients, blowup, &twiddles, 1 << blowup).is_err());
            }
        }
    }

    #[test]
    fn blockwise_static_columns_match_existing_lifted_root_and_decommitment() {
        for blowup in [1, 2] {
            let source_logs = [2, 4, 5, 9];
            let lifting_log = 10 + blowup;
            let config = PcsConfig::from_fri_and_lifting_size(
                FriConfig::new(10, 0, blowup, 3, 1),
                lifting_log,
            );
            let twiddles =
                SimdBackend::precompute_twiddles(CanonicCoset::new(lifting_log).half_coset());
            let coefficients = source_logs
                .into_iter()
                .enumerate()
                .map(|(column, log_size)| {
                    let values = (0..1_u32 << log_size)
                        .map(|row| M31::from(row * 31 + column as u32 * 13 + 7))
                        .collect();
                    CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                        CanonicCoset::new(log_size).circle_domain(),
                        values,
                    )
                    .interpolate_with_twiddles(&twiddles)
                })
                .collect::<Vec<_>>();
            let pool = BaseColumnPool::new();
            let reference = CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(
                coefficients.clone(),
                blowup,
                &twiddles,
                true,
                lifting_log,
                &pool,
            );
            let metadata = PersistentPreprocessedCacheMetadata {
                format_version: 3,
                binding_digest: [7; 48],
                content_digest: [11; 48],
                n_vars: 16,
                first_permutation_row: 0,
                n_outputs: 0,
                trace_log_size: 9,
                columns: source_logs
                    .into_iter()
                    .enumerate()
                    .map(|(column, log_size)| PersistentPreprocessedColumnMetadata {
                        id: PreProcessedColumnId { id: format!("column-{column}") },
                        len: 1 << log_size,
                        payload_bytes: 4 << log_size,
                        digest: [column as u8; 48],
                    })
                    .collect(),
            };
            let directory = scratch();
            let destination = directory.path().join("pcs");
            let mut selected = None;
            let mut block = None;
            let persisted = PersistentPreprocessedPcsTree::persist_from_lde_rows(
                &destination,
                &metadata,
                config,
                reference.commitment_root(),
                |column, row| {
                    let block_index = row >> source_logs[column];
                    if selected != Some((column, block_index)) {
                        block = Some(
                            evaluate_lde_block(
                                &coefficients[column],
                                blowup,
                                &twiddles,
                                block_index,
                            )
                            .map_err(|_| {
                                PersistentMerkleTreeError::InvalidFormat("FFT block failed")
                            })?,
                        );
                        selected = Some((column, block_index));
                    }
                    Ok(block.as_ref().unwrap().values.at(row % (1 << source_logs[column])))
                },
            )
            .unwrap();
            assert_eq!(persisted.root(), reference.commitment_root());
            let queries = [0, 1, 19, (1 << lifting_log) - 1];
            let (expected_values, expected_decommitment) = reference.decommit(&queries).unwrap();
            let (values, decommitment) = persisted.decommit(&queries).unwrap();
            assert_eq!(values, expected_values);
            assert_eq!(
                decommitment.decommitment.hash_witness,
                expected_decommitment.decommitment.hash_witness,
            );
            assert_eq!(decommitment.aux.all_node_values, expected_decommitment.aux.all_node_values);
            let reopened = PersistentPreprocessedPcsTree::open_verified(
                &destination,
                &metadata,
                config,
                reference.commitment_root(),
            )
            .unwrap();
            assert_eq!(reopened.root(), persisted.root());
        }
    }

    #[test]
    fn cache_column_lde_rejects_budget_and_corruption_before_publication() {
        use circuit_common::N_RESERVED;
        use circuit_common::preprocessed::PreprocessedCircuit;
        use circuits::context::Context;
        use circuits::ivalue::NoValue;

        let directory = scratch();
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        let preprocessed = PreprocessedCircuit::preprocess_circuit_owned(context.finalize(false));
        let cache = preprocessed
            .persist_static_preprocessing(directory.path().join("cache"), b"static-lde-test/v1")
            .unwrap();
        drop(preprocessed);
        let config = PcsConfig::from_fri_and_trace_size(
            FriConfig::new(10, 0, 2, 3, 1),
            cache.metadata().trace_log_size,
        );
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(config.preprocessed_lifting_log_size).half_coset(),
        );
        let destination = directory.path().join("pcs");
        assert!(matches!(
            PersistentPreprocessedPcsTree::persist_from_preprocessing_cache(
                &destination,
                &cache,
                config,
                &twiddles,
                0,
                1024 * 1024 * 1024,
            ),
            Err(super::super::PersistentPreprocessedPcsTreeError::ColumnLde(
                StaticColumnLdeError::MemoryLimit { .. }
            ))
        ));
        assert!(!destination.exists());

        let payload = cache.root().join("column-000000.bin");
        let mut bytes = std::fs::read(&payload).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(payload, bytes).unwrap();
        assert!(matches!(
            PersistentPreprocessedPcsTree::persist_from_preprocessing_cache(
                &destination,
                &cache,
                config,
                &twiddles,
                256 * 1024 * 1024,
                1024 * 1024 * 1024,
            ),
            Err(super::super::PersistentPreprocessedPcsTreeError::ColumnLde(
                StaticColumnLdeError::Cache(_)
            ))
        ));
        assert!(!destination.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
