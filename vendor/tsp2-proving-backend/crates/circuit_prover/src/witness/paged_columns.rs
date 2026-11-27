use std::path::Path;
use std::sync::Arc;

use stwo::core::fields::m31::BaseField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::CommitmentTreeStorageError;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation};
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::vcs_lifted::persistent::{
    MAX_VALUE_PAGE_ROWS, PersistentLiftedMerkleTree, PersistentMerkleHashCodec,
    PersistentMerkleStorageBudget, PersistentMerkleTreeError,
};
use stwo_constraint_framework::TransactionPrivateInteractionStore;

use crate::persistent_preprocessed_tree::{evaluate_lde_block, static_column_lde_memory_plan};

pub(crate) enum TraceColumn {
    SecureCoordinate {
        store: Arc<TransactionPrivateInteractionStore>,
        column: usize,
        coordinate: usize,
    },
    Polynomial(CircleCoefficients<SimdBackend>),
}

impl TraceColumn {
    pub(crate) fn secure_coordinates(
        store: Arc<TransactionPrivateInteractionStore>,
        expected_context_digest: &[u8; 32],
    ) -> Result<Vec<Self>, CommitmentTreeStorageError> {
        let metadata = store.metadata();
        if &metadata.context_digest != expected_context_digest {
            return Err(error("private trace belongs to another proof attempt"));
        }
        if metadata.row_count < 16 || !metadata.row_count.is_power_of_two() {
            return Err(error("private trace has an invalid SIMD row count"));
        }
        let mut columns = Vec::with_capacity(metadata.column_count * 4);
        for column in 0..metadata.column_count {
            for coordinate in 0..4 {
                columns.push(Self::SecureCoordinate {
                    store: Arc::clone(&store),
                    column,
                    coordinate,
                });
            }
        }
        Ok(columns)
    }

    pub(crate) fn log_size(&self) -> u32 {
        match self {
            Self::SecureCoordinate { store, .. } => store.metadata().row_count.ilog2(),
            Self::Polynomial(polynomial) => polynomial.log_size(),
        }
    }

    fn resident_bytes(&self) -> Result<usize, CommitmentTreeStorageError> {
        match self {
            Self::SecureCoordinate { .. } => Ok(0),
            Self::Polynomial(polynomial) => polynomial
                .coeffs
                .len()
                .checked_mul(4)
                .ok_or_else(|| error("resident trace column size overflows")),
        }
    }

    fn into_polynomial(
        self,
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<CircleCoefficients<SimdBackend>, CommitmentTreeStorageError> {
        match self {
            Self::Polynomial(polynomial) => Ok(polynomial),
            Self::SecureCoordinate { store, column, coordinate } => {
                let metadata = store.metadata();
                let mut values = BaseColumn::zeros(metadata.row_count);
                let mut offset = 0_usize;
                for page in 0..store.page_count(column).map_err(storage_error)? {
                    let source = store.read_page(column, page).map_err(storage_error)?;
                    let end = offset
                        .checked_add(source.len())
                        .ok_or_else(|| error("private trace page offset overflows"))?;
                    let target = values
                        .as_mut_slice()
                        .get_mut(offset..end)
                        .ok_or_else(|| error("private trace pages exceed the column length"))?;
                    for (target, value) in target.iter_mut().zip(source) {
                        *target = value.to_m31_array()[coordinate];
                    }
                    offset = end;
                }
                if offset != metadata.row_count {
                    return Err(error("private trace pages do not cover the column"));
                }
                Ok(CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                    CanonicCoset::new(metadata.row_count.ilog2()).circle_domain(),
                    values,
                )
                .interpolate_with_twiddles(twiddles))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TracePcsBudget {
    pub maximum_working_bytes: usize,
    pub maximum_storage_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TracePcsPlan {
    pub working_bytes: usize,
    pub value_bytes: u64,
    pub merkle_bytes: u64,
    pub storage_bytes: u64,
}

pub(crate) fn trace_pcs_plan<C: PersistentMerkleHashCodec>(
    columns: &[TraceColumn],
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<TracePcsPlan, CommitmentTreeStorageError> {
    if columns.is_empty() || config.trace_lifting_log_size > 30 {
        return Err(error("private PCS needs columns in a representable circle domain"));
    }
    let mut value_bytes = 0_u64;
    let mut largest_working = 0;
    let mut resident_bytes = 0_usize;
    let mut page_metadata = 0_u64;
    for column in columns {
        let source_log = column.log_size();
        let lde_log = source_log
            .checked_add(config.fri_config.log_blowup_factor)
            .ok_or_else(|| error("private trace LDE size overflows"))?;
        if lde_log > config.trace_lifting_log_size || lde_log > 30 {
            return Err(error("private trace column exceeds its committed domain"));
        }
        let domain = CanonicCoset::new(lde_log).circle_domain();
        if !domain.half_coset.is_doubling_of(twiddles.root_coset) {
            return Err(error("private trace twiddles do not cover its LDE domain"));
        }
        let plan = static_column_lde_memory_plan(source_log, twiddles).map_err(storage_error)?;
        largest_working = largest_working.max(plan.working_bytes);
        resident_bytes = resident_bytes
            .checked_add(column.resident_bytes()?)
            .ok_or_else(|| error("resident trace size overflows"))?;
        let bytes = (1_u64 << lde_log)
            .checked_mul(4)
            .ok_or_else(|| error("private trace value size overflows"))?;
        value_bytes = value_bytes
            .checked_add(bytes)
            .ok_or_else(|| error("private trace value size overflows"))?;
        page_metadata = page_metadata
            .checked_add(bytes.div_ceil((MAX_VALUE_PAGE_ROWS * 4) as u64) * 64)
            .ok_or_else(|| error("private trace page metadata overflows"))?;
    }
    let merkle_bytes = ((1_u64 << (config.trace_lifting_log_size + 1)) - 1)
        .checked_mul(C::HASH_BYTES as u64)
        .ok_or_else(|| error("private trace Merkle size overflows"))?;
    let metadata = page_metadata
        .checked_add((columns.len() as u64) * 512 + 1024 * 1024)
        .ok_or_else(|| error("private trace metadata overflows"))?;
    let storage_bytes = value_bytes
        .checked_add(merkle_bytes)
        .and_then(|bytes| bytes.checked_add(metadata))
        .ok_or_else(|| error("private trace storage size overflows"))?;
    let working_bytes = largest_working
        .checked_add(resident_bytes)
        .and_then(|bytes| bytes.checked_add(usize::try_from(metadata).ok()?.checked_mul(2)?))
        .and_then(|bytes| bytes.checked_add(columns.len().checked_mul(MAX_VALUE_PAGE_ROWS * 4)?))
        .and_then(|bytes| bytes.checked_add(1024 * 1024))
        .ok_or_else(|| error("private trace working size overflows"))?;
    Ok(TracePcsPlan { working_bytes, value_bytes, merkle_bytes, storage_bytes })
}

/// Uses the unchanged PCS interpolation, LDE ordering and lifted Merkle tree.
/// Private base/interaction columns are consumed one coordinate at a time.
pub(crate) fn persist_trace_columns<C: PersistentMerkleHashCodec>(
    destination: impl AsRef<Path>,
    binding: &[u8],
    columns: Vec<TraceColumn>,
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
    budget: TracePcsBudget,
) -> Result<PersistentLiftedMerkleTree<C>, CommitmentTreeStorageError> {
    persist_trace_columns_inner::<C>(
        destination.as_ref(),
        binding,
        columns,
        config,
        twiddles,
        budget,
        None,
    )
}

pub(crate) fn trace_pcs_plan_with_cap<C: PersistentMerkleHashCodec>(
    columns: &[TraceColumn],
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
    cap_log: u32,
) -> Result<TracePcsPlan, CommitmentTreeStorageError> {
    let mut plan = trace_pcs_plan::<C>(columns, config, twiddles)?;
    let logs: Vec<_> = columns
        .iter()
        .map(|column| column.log_size() + config.fri_config.log_blowup_factor)
        .collect();
    let footprint = PersistentLiftedMerkleTree::<C>::cap_storage_footprint(
        &logs,
        config.trace_lifting_log_size,
        cap_log.min(config.trace_lifting_log_size),
    )
    .map_err(storage_error)?;
    plan.storage_bytes = plan
        .storage_bytes
        .checked_sub(plan.merkle_bytes)
        .and_then(|bytes| bytes.checked_add(footprint.retained_layer_bytes))
        .ok_or_else(|| error("private cap footprint overflows"))?;
    plan.storage_bytes = plan.storage_bytes.max(footprint.total_ssd_bytes);
    plan.merkle_bytes = footprint.retained_layer_bytes;
    plan.working_bytes = plan.working_bytes.max(footprint.working_bytes);
    Ok(plan)
}

pub(crate) fn persist_trace_columns_with_cap<C: PersistentMerkleHashCodec>(
    destination: impl AsRef<Path>,
    binding: &[u8],
    columns: Vec<TraceColumn>,
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
    budget: TracePcsBudget,
    cap_log: u32,
) -> Result<PersistentLiftedMerkleTree<C>, CommitmentTreeStorageError> {
    persist_trace_columns_inner::<C>(
        destination.as_ref(),
        binding,
        columns,
        config,
        twiddles,
        budget,
        Some(cap_log),
    )
}

fn persist_trace_columns_inner<C: PersistentMerkleHashCodec>(
    destination: &Path,
    binding: &[u8],
    columns: Vec<TraceColumn>,
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
    budget: TracePcsBudget,
    cap_log: Option<u32>,
) -> Result<PersistentLiftedMerkleTree<C>, CommitmentTreeStorageError> {
    let plan = if let Some(cap) = cap_log {
        trace_pcs_plan_with_cap::<C>(&columns, config, twiddles, cap)?
    } else {
        trace_pcs_plan::<C>(&columns, config, twiddles)?
    };
    if plan.working_bytes > budget.maximum_working_bytes {
        return Err(error(format!(
            "private PCS needs {} working bytes; limit is {}",
            plan.working_bytes, budget.maximum_working_bytes
        )));
    }
    if plan.storage_bytes > budget.maximum_storage_bytes {
        return Err(error(format!(
            "private PCS needs up to {} storage bytes; limit is {}",
            plan.storage_bytes, budget.maximum_storage_bytes
        )));
    }
    tracing::debug!(
        value_bytes = plan.value_bytes,
        merkle_bytes = plan.merkle_bytes,
        storage_bytes = plan.storage_bytes,
        working_bytes = plan.working_bytes,
        "Private trace PCS resource admission"
    );
    let logs = columns
        .iter()
        .map(|column| column.log_size() + config.fri_config.log_blowup_factor)
        .collect::<Vec<_>>();
    let mut sources = columns.into_iter();
    let mut current_column = 0;
    let mut next_row = 0;
    let mut polynomial = None;
    let mut block: Option<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> = None;
    let mut block_index = usize::MAX;
    let mut source_error = None;
    let fill = |column: usize, row: usize| {
        let result = (|| -> Result<BaseField, CommitmentTreeStorageError> {
            if column != current_column || row != next_row {
                return Err(error("private PCS rows must be emitted in canonical column order"));
            }
            if polynomial.is_none() {
                polynomial = Some(
                    sources
                        .next()
                        .ok_or_else(|| error("private PCS source column is absent"))?
                        .into_polynomial(twiddles)?,
                );
            }
            let coefficients = polynomial.as_ref().expect("the verified source was interpolated");
            let source_rows = 1_usize << coefficients.log_size();
            let wanted_block = row / source_rows;
            if wanted_block != block_index {
                block = None;
                block = Some(
                    evaluate_lde_block(
                        coefficients,
                        config.fri_config.log_blowup_factor,
                        twiddles,
                        wanted_block,
                    )
                    .map_err(storage_error)?,
                );
                block_index = wanted_block;
            }
            let value =
                block.as_ref().expect("LDE block was evaluated").values.at(row % source_rows);
            next_row += 1;
            if next_row == 1_usize << logs[column] {
                block = None;
                polynomial = None;
                block_index = usize::MAX;
                next_row = 0;
                current_column += 1;
            }
            Ok(value)
        })();
        result.map_err(|error| {
            source_error = Some(error);
            PersistentMerkleTreeError::InvalidFormat("private trace source failed")
        })
    };
    let tree = if let Some(cap) = cap_log {
        PersistentLiftedMerkleTree::<C>::write_from_rows_with_cap(
            destination,
            binding,
            &logs,
            config.trace_lifting_log_size,
            cap.min(config.trace_lifting_log_size),
            PersistentMerkleStorageBudget {
                max_working_bytes: budget.maximum_working_bytes,
                max_ssd_bytes: budget.maximum_storage_bytes,
            },
            fill,
        )
    } else {
        PersistentLiftedMerkleTree::<C>::write_from_rows(
            destination,
            binding,
            &logs,
            config.trace_lifting_log_size,
            fill,
        )
    };
    if let Some(error) = source_error {
        return Err(error);
    }
    tree.map_err(storage_error)
}

fn error(message: impl Into<String>) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(message)
}

fn storage_error(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    self::error(error.to_string())
}

#[cfg(test)]
#[path = "paged_columns_test.rs"]
mod tests;
