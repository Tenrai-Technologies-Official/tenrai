use std::collections::HashSet;
use std::error::Error;
use std::fmt;

use circuit_common::preprocessed::{
    PersistentPreprocessedCacheMetadata, PersistentPreprocessedCircuit, PreprocessedCircuit,
};
use stwo::core::ColumnVec;
use stwo::core::fields::m31::BaseField;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs_lifted::Hasher;
use stwo::core::vcs_lifted::verifier::ExtendedMerkleDecommitmentLifted;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::pcs::quotient_ops::PagedLdeColumns;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::vcs_lifted::persistent::{
    Blake2sPersistentMerkleCodec, MAX_VALUE_PAGE_ROWS, PersistentLiftedMerkleTree,
    PersistentM31ValueReader, PersistentMerkleHashCodec, PersistentMerkleStorageBudget,
    PersistentMerkleTreeError,
};
use stwo::prover::{
    CommitmentTreeProver, CommitmentTreeStorage, CommitmentTreeStorageError,
    PreprocessedColumnPageError, PreprocessedColumnPageProvider,
};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::persistent_preprocessed_lde::{
    PersistentPreprocessedLdeCapabilityError, static_preprocessed_source_log_size,
    validate_persistent_preprocessed_lde_capability,
};

#[path = "persistent_static_column_lde.rs"]
mod static_column_lde;

use static_column_lde::StaticColumnLdeRows;
pub(crate) use static_column_lde::evaluate_lde_block;
pub use static_column_lde::{
    StaticColumnLdeError, StaticColumnLdeMemoryPlan, static_column_lde_memory_plan,
};
#[cfg(test)]
use stwo::prover::vcs_lifted::persistent::PersistentBlake2sMerkleTree;

pub const PERSISTENT_PREPROCESSED_TREE_ARTIFACT_VERSION: u32 = 1;
const PERSISTENT_PREPROCESSED_TREE_BINDING_DOMAIN: &[u8] =
    b"TENRAI/TSP2/PERSISTENT-PREPROCESSED-PCS/V1";

/// Merkle-root type selected by a persistent PCS codec.
pub type PersistentPcsHash<C> = <<C as PersistentMerkleHashCodec>::MerkleHasher as Hasher>::Hash;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentStaticPcsStoragePlan {
    pub lde_value_bytes: u64,
    pub merkle_node_count: u64,
    pub merkle_hash_bytes: usize,
    pub merkle_layer_bytes: u64,
    pub storage_upper_bound_bytes: u64,
    pub metadata_upper_bound_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentStaticPcsResourcePlan {
    pub storage: PersistentStaticPcsStoragePlan,
    pub working_upper_bound_bytes: usize,
    pub largest_column: StaticColumnLdeMemoryPlan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersistentPreprocessedTreeBindingError {
    Capability(PersistentPreprocessedLdeCapabilityError),
    Layout(&'static str),
    CountDoesNotFitU32,
}

impl fmt::Display for PersistentPreprocessedTreeBindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capability(error) => error.fmt(formatter),
            Self::Layout(reason) => {
                write!(formatter, "invalid persistent preprocessed tree layout: {reason}")
            }
            Self::CountDoesNotFitU32 => {
                write!(formatter, "persistent preprocessed tree count does not fit u32")
            }
        }
    }
}

impl Error for PersistentPreprocessedTreeBindingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Capability(error) => Some(error),
            Self::Layout(_) | Self::CountDoesNotFitU32 => None,
        }
    }
}

impl From<PersistentPreprocessedLdeCapabilityError> for PersistentPreprocessedTreeBindingError {
    fn from(error: PersistentPreprocessedLdeCapabilityError) -> Self {
        Self::Capability(error)
    }
}

/// Canonical public identity for a persisted preprocessed PCS tree.
///
/// The existing PCS Merkle root remains the transcript commitment. These bytes
/// bind its persisted artifact to one verified cache, ordered LDE layout, PCS
/// configuration, and Merkle codec before local opening.
pub fn persistent_preprocessed_tree_binding(
    cache: &PersistentPreprocessedCacheMetadata,
    ordered_column_ids: &[PreProcessedColumnId],
    lde_column_log_sizes: &[u32],
    pcs_config: PcsConfig,
) -> Result<Vec<u8>, PersistentPreprocessedTreeBindingError> {
    persistent_preprocessed_tree_binding_for::<Blake2sPersistentMerkleCodec>(
        cache,
        ordered_column_ids,
        lde_column_log_sizes,
        pcs_config,
    )
}

/// Codec-bound form of [`persistent_preprocessed_tree_binding`]. A persisted
/// artifact cannot be reused under a different Merkle hash encoding.
pub fn persistent_preprocessed_tree_binding_for<C: PersistentMerkleHashCodec>(
    cache: &PersistentPreprocessedCacheMetadata,
    ordered_column_ids: &[PreProcessedColumnId],
    lde_column_log_sizes: &[u32],
    pcs_config: PcsConfig,
) -> Result<Vec<u8>, PersistentPreprocessedTreeBindingError> {
    let static_source_log_size = static_preprocessed_source_log_size(cache)?;
    validate_persistent_preprocessed_lde_capability(static_source_log_size, pcs_config)?;
    if ordered_column_ids.len() != cache.columns.len()
        || lde_column_log_sizes.len() != cache.columns.len()
    {
        return Err(PersistentPreprocessedTreeBindingError::Layout(
            "column count does not match the verified cache",
        ));
    }
    if pcs_config.preprocessed_lifting_log_size < pcs_config.fri_config.log_blowup_factor {
        return Err(PersistentPreprocessedTreeBindingError::Layout(
            "preprocessed lifting size is smaller than the FRI blowup",
        ));
    }

    let mut bytes = Vec::new();
    write_bytes(&mut bytes, PERSISTENT_PREPROCESSED_TREE_BINDING_DOMAIN)?;
    write_u32(&mut bytes, PERSISTENT_PREPROCESSED_TREE_ARTIFACT_VERSION);
    write_bytes(&mut bytes, C::IDENTIFIER)?;

    write_u32(&mut bytes, cache.format_version);
    bytes.extend_from_slice(&cache.binding_digest);
    bytes.extend_from_slice(&cache.content_digest);
    write_usize(&mut bytes, cache.n_vars)?;
    write_usize(&mut bytes, cache.first_permutation_row)?;
    write_usize(&mut bytes, cache.n_outputs)?;
    write_u32(&mut bytes, cache.trace_log_size);

    write_u32(
        &mut bytes,
        u32::try_from(cache.columns.len())
            .map_err(|_| PersistentPreprocessedTreeBindingError::CountDoesNotFitU32)?,
    );
    for ((cached, id), &lde_log_size) in
        cache.columns.iter().zip(ordered_column_ids).zip(lde_column_log_sizes)
    {
        if cached.id != *id {
            return Err(PersistentPreprocessedTreeBindingError::Layout(
                "LDE column order does not match the verified cache",
            ));
        }
        let source_log_size = canonical_log_size(cached.len)?;
        let expected_lde_log_size = source_log_size
            .checked_add(pcs_config.fri_config.log_blowup_factor)
            .ok_or(PersistentPreprocessedTreeBindingError::Layout("LDE column size overflows"))?;
        if lde_log_size != expected_lde_log_size {
            return Err(PersistentPreprocessedTreeBindingError::Layout(
                "LDE column size does not match cache and FRI blowup",
            ));
        }
        if lde_log_size > pcs_config.preprocessed_lifting_log_size {
            return Err(PersistentPreprocessedTreeBindingError::Layout(
                "LDE column exceeds the preprocessed tree height",
            ));
        }

        write_bytes(&mut bytes, cached.id.id.as_bytes())?;
        write_usize(&mut bytes, cached.len)?;
        write_u64(&mut bytes, cached.payload_bytes);
        bytes.extend_from_slice(&cached.digest);
        write_u32(&mut bytes, lde_log_size);
    }

    let fri = pcs_config.fri_config;
    write_u32(&mut bytes, fri.pow_bits);
    write_u32(&mut bytes, fri.log_blowup_factor);
    write_u32(&mut bytes, fri.log_last_layer_degree_bound);
    write_usize(&mut bytes, fri.n_queries)?;
    write_u32(&mut bytes, fri.fold_step);
    write_u32(&mut bytes, pcs_config.trace_lifting_log_size);
    write_u32(&mut bytes, pcs_config.preprocessed_lifting_log_size);
    Ok(bytes)
}

/// An immutable, file-backed copy of the public preprocessed LDE tree.
///
/// The tree's root and decommitment grammar are the existing PCS Merkle root
/// and lifted decommitment grammar for its selected codec. This type is
/// intentionally restricted to public static preprocessing; it does not
/// contain witness values, blinding, or a replacement PCS/FRI protocol.
#[derive(Clone, Debug)]
pub struct PersistentPreprocessedPcsTreeFor<C: PersistentMerkleHashCodec> {
    tree: PersistentLiftedMerkleTree<C>,
    cache_metadata: PersistentPreprocessedCacheMetadata,
    pcs_config: PcsConfig,
}

/// Blake2s-compatible persistent PCS tree used by existing callers.
pub type PersistentPreprocessedPcsTree =
    PersistentPreprocessedPcsTreeFor<Blake2sPersistentMerkleCodec>;

/// Bounded composition reader for a selected subset of public static LDE
/// columns.  It reads the exact values committed by
/// [`PersistentPreprocessedPcsTreeFor`]; it is not a commitment replacement and
/// never contains a witness or blinding material.
pub struct PersistentPreprocessedCompositionPages {
    reader: PersistentM31ValueReader,
    selected_columns: HashSet<usize>,
    column_log_sizes: Vec<u32>,
}

impl PreprocessedColumnPageProvider for PersistentPreprocessedCompositionPages {
    fn supports_columns(&self, columns: &[usize]) -> bool {
        !columns.is_empty() && columns.iter().all(|column| self.selected_columns.contains(column))
    }

    fn max_page_rows(&self) -> usize {
        MAX_VALUE_PAGE_ROWS
    }

    fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError> {
        self.column_log_sizes.get(column).copied().ok_or(PreprocessedColumnPageError::Layout(
            "persistent preprocessed composition column is outside the PCS layout",
        ))
    }

    fn read_page(
        &mut self,
        columns: &[usize],
        rows: std::ops::Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
        if !self.supports_columns(columns) {
            return Err(PreprocessedColumnPageError::Layout(
                "persistent preprocessed composition request contains an unbound column",
            ));
        }
        if rows.start > rows.end || rows.end - rows.start > MAX_VALUE_PAGE_ROWS {
            return Err(PreprocessedColumnPageError::Layout(
                "persistent preprocessed composition request exceeds one bounded page",
            ));
        }
        columns
            .iter()
            .map(|&column| {
                self.reader
                    .read_page(column, rows.clone())
                    .map_err(|error| PreprocessedColumnPageError::Source(error.to_string()))
            })
            .collect()
    }
}

#[derive(Debug)]
pub enum PersistentPreprocessedPcsTreeError {
    Binding(PersistentPreprocessedTreeBindingError),
    Storage(PersistentMerkleTreeError),
    Layout(&'static str),
    ColumnLde(StaticColumnLdeError),
    StorageLimit { required: u64, maximum: u64 },
}

impl fmt::Display for PersistentPreprocessedPcsTreeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Binding(error) => error.fmt(formatter),
            Self::Storage(error) => error.fmt(formatter),
            Self::Layout(reason) => {
                write!(formatter, "invalid persistent preprocessed PCS tree: {reason}")
            }
            Self::ColumnLde(error) => error.fmt(formatter),
            Self::StorageLimit { required, maximum } => write!(
                formatter,
                "persistent static PCS needs up to {required} bytes, exceeding limit {maximum}"
            ),
        }
    }
}

impl Error for PersistentPreprocessedPcsTreeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Binding(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Layout(_) | Self::StorageLimit { .. } => None,
            Self::ColumnLde(error) => Some(error),
        }
    }
}

impl From<PersistentPreprocessedTreeBindingError> for PersistentPreprocessedPcsTreeError {
    fn from(error: PersistentPreprocessedTreeBindingError) -> Self {
        Self::Binding(error)
    }
}

impl From<PersistentMerkleTreeError> for PersistentPreprocessedPcsTreeError {
    fn from(error: PersistentMerkleTreeError) -> Self {
        Self::Storage(error)
    }
}

impl<C: PersistentMerkleHashCodec> PersistentPreprocessedPcsTreeFor<C> {
    /// Checked data-volume and buffer bounds for the existing persistent tree.
    /// The storage bound includes all LDE values, binary Merkle layers and a
    /// conservative allowance for current manifest/page-digest metadata.
    pub fn storage_plan(
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
    ) -> Result<PersistentStaticPcsStoragePlan, PersistentPreprocessedPcsTreeError> {
        let (_, lde_logs, _) = static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        let overflow = || PersistentPreprocessedPcsTreeError::Layout("resource size overflows");
        let mut lde_value_bytes = 0_u64;
        let mut value_block_count = 0_u64;
        let value_block_bytes = (MAX_VALUE_PAGE_ROWS as u64) * 4;
        for log_size in lde_logs {
            let bytes = 1_u64
                .checked_shl(log_size)
                .and_then(|len| len.checked_mul(4))
                .ok_or_else(overflow)?;
            lde_value_bytes = lde_value_bytes.checked_add(bytes).ok_or_else(overflow)?;
            value_block_count = value_block_count
                .checked_add(bytes.div_ceil(value_block_bytes))
                .ok_or_else(overflow)?;
        }
        let layers = u64::from(pcs_config.preprocessed_lifting_log_size) + 1;
        let merkle_node_count = 1_u64
            .checked_shl(pcs_config.preprocessed_lifting_log_size + 1)
            .and_then(|nodes| nodes.checked_sub(1))
            .ok_or_else(overflow)?;
        let merkle_layer_bytes = merkle_node_count
            .checked_mul(u64::try_from(C::HASH_BYTES).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
        let columns = u64::try_from(cache.columns.len()).map_err(|_| overflow())?;
        let metadata_upper_bytes = value_block_count
            .checked_mul(64)
            .and_then(|bytes| bytes.checked_add(columns.checked_mul(512)?))
            .and_then(|bytes| bytes.checked_add(layers.checked_mul(128)?))
            .and_then(|bytes| bytes.checked_add(C::IDENTIFIER.len() as u64))
            .and_then(|bytes| bytes.checked_add(1024 * 1024))
            .ok_or_else(overflow)?;
        let storage_upper_bound_bytes = lde_value_bytes
            .checked_add(merkle_layer_bytes)
            .and_then(|bytes| bytes.checked_add(metadata_upper_bytes))
            .ok_or_else(overflow)?;
        Ok(PersistentStaticPcsStoragePlan {
            lde_value_bytes,
            merkle_node_count,
            merkle_hash_bytes: C::HASH_BYTES,
            merkle_layer_bytes,
            storage_upper_bound_bytes,
            metadata_upper_bound_bytes: metadata_upper_bytes,
        })
    }

    pub fn resource_plan(
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<PersistentStaticPcsResourcePlan, PersistentPreprocessedPcsTreeError> {
        let storage = Self::storage_plan(cache, pcs_config)?;
        let overflow = || PersistentPreprocessedPcsTreeError::Layout("resource size overflows");
        let source_log = static_preprocessed_source_log_size(cache)
            .map_err(PersistentPreprocessedTreeBindingError::from)?;
        let largest_column = static_column_lde_memory_plan(source_log, twiddles)
            .map_err(PersistentPreprocessedPcsTreeError::ColumnLde)?;
        let metadata_and_page_bytes = storage
            .metadata_upper_bound_bytes
            .checked_mul(2)
            .and_then(|bytes| {
                bytes.checked_add(
                    u64::try_from(cache.columns.len())
                        .ok()?
                        .checked_mul(u64::try_from(MAX_VALUE_PAGE_ROWS).ok()?.checked_mul(4)?)?,
                )
            })
            .and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(overflow)?;
        let working_upper_bound_bytes = largest_column
            .working_bytes
            .checked_add(metadata_and_page_bytes)
            .ok_or_else(overflow)?;
        Ok(PersistentStaticPcsResourcePlan { storage, working_upper_bound_bytes, largest_column })
    }

    /// Storage-only cap: the root, canonical static values and public circuit binding are
    /// unchanged.
    pub fn storage_plan_with_cap(
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
        cap_log: u32,
    ) -> Result<PersistentStaticPcsStoragePlan, PersistentPreprocessedPcsTreeError> {
        let mut plan = Self::storage_plan(cache, pcs_config)?;
        let cap = cap_log.min(pcs_config.preprocessed_lifting_log_size);
        let (_, logs, _) = static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        let footprint = PersistentLiftedMerkleTree::<C>::cap_storage_footprint(
            &logs,
            pcs_config.preprocessed_lifting_log_size,
            cap,
        )?;
        plan.storage_upper_bound_bytes = plan
            .storage_upper_bound_bytes
            .checked_sub(plan.merkle_layer_bytes)
            .and_then(|bytes| bytes.checked_add(footprint.retained_layer_bytes))
            .ok_or(PersistentPreprocessedPcsTreeError::Layout("cap storage size overflows"))?
            .max(footprint.total_ssd_bytes);
        plan.merkle_node_count = (1u64 << (cap + 1)) - 1;
        plan.merkle_layer_bytes = footprint.retained_layer_bytes;
        Ok(plan)
    }

    pub fn resource_plan_with_cap(
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
        cap_log: u32,
    ) -> Result<PersistentStaticPcsResourcePlan, PersistentPreprocessedPcsTreeError> {
        let mut plan = Self::resource_plan(cache, pcs_config, twiddles)?;
        plan.storage = Self::storage_plan_with_cap(cache, pcs_config, cap_log)?;
        let (_, logs, _) = static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        let footprint = PersistentLiftedMerkleTree::<C>::cap_storage_footprint(
            &logs,
            pcs_config.preprocessed_lifting_log_size,
            cap_log.min(pcs_config.preprocessed_lifting_log_size),
        )?;
        let merkle_working = plan
            .largest_column
            .shared_twiddle_bytes
            .checked_add(footprint.working_bytes)
            .and_then(|bytes| {
                bytes.checked_add(
                    usize::try_from(plan.storage.metadata_upper_bound_bytes)
                        .ok()?
                        .checked_mul(2)?,
                )
            })
            .ok_or(PersistentPreprocessedPcsTreeError::Layout("cap working size overflows"))?;
        plan.working_upper_bound_bytes = plan.working_upper_bound_bytes.max(merkle_working);
        Ok(plan)
    }

    /// Builds the existing PCS tree from verified static columns, retaining
    /// only one polynomial and one source-sized FFT block. The returned root
    /// is locally computed; trusted reopen still checks its expected root.
    /// `maximum_working_bytes` includes the supplied twiddle buffers and column
    /// FFT buffers, but not the caller's unrelated resident data.
    pub fn persist_from_preprocessing_cache(
        destination: impl AsRef<std::path::Path>,
        cache: &PersistentPreprocessedCircuit,
        pcs_config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
        maximum_working_bytes: usize,
        maximum_storage_bytes: u64,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError> {
        Self::persist_from_preprocessing_cache_inner(
            destination.as_ref(),
            cache,
            pcs_config,
            twiddles,
            maximum_working_bytes,
            maximum_storage_bytes,
            None,
        )
    }

    pub fn persist_from_preprocessing_cache_with_cap(
        destination: impl AsRef<std::path::Path>,
        cache: &PersistentPreprocessedCircuit,
        pcs_config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
        maximum_working_bytes: usize,
        maximum_storage_bytes: u64,
        cap_log: u32,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError> {
        Self::persist_from_preprocessing_cache_inner(
            destination.as_ref(),
            cache,
            pcs_config,
            twiddles,
            maximum_working_bytes,
            maximum_storage_bytes,
            Some(cap_log),
        )
    }

    fn persist_from_preprocessing_cache_inner(
        destination: &std::path::Path,
        cache: &PersistentPreprocessedCircuit,
        pcs_config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
        maximum_working_bytes: usize,
        maximum_storage_bytes: u64,
        cap_log: Option<u32>,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError> {
        let plan = if let Some(cap) = cap_log {
            Self::resource_plan_with_cap(cache.metadata(), pcs_config, twiddles, cap)?
        } else {
            Self::resource_plan(cache.metadata(), pcs_config, twiddles)?
        };
        if plan.storage.storage_upper_bound_bytes > maximum_storage_bytes {
            return Err(PersistentPreprocessedPcsTreeError::StorageLimit {
                required: plan.storage.storage_upper_bound_bytes,
                maximum: maximum_storage_bytes,
            });
        }
        if plan.working_upper_bound_bytes > maximum_working_bytes {
            return Err(PersistentPreprocessedPcsTreeError::ColumnLde(
                StaticColumnLdeError::MemoryLimit {
                    required: plan.working_upper_bound_bytes,
                    maximum: maximum_working_bytes,
                },
            ));
        }
        let (_, lde_column_log_sizes, binding) =
            static_tree_layout_from_cache_for::<C>(cache.metadata(), pcs_config)?;
        let mut rows = StaticColumnLdeRows::new(cache, pcs_config, twiddles, maximum_working_bytes)
            .map_err(PersistentPreprocessedPcsTreeError::ColumnLde)?;
        let mut source_error = None;
        let fill = |column, row| match rows.value_at(column, row) {
            Ok(value) => Ok(value),
            Err(error) => {
                source_error = Some(error);
                Err(PersistentMerkleTreeError::InvalidFormat(
                    "verified static column LDE production failed",
                ))
            }
        };
        let tree = if let Some(cap) = cap_log {
            PersistentLiftedMerkleTree::<C>::write_from_rows_with_cap(
                destination,
                &binding,
                &lde_column_log_sizes,
                pcs_config.preprocessed_lifting_log_size,
                cap.min(pcs_config.preprocessed_lifting_log_size),
                PersistentMerkleStorageBudget {
                    max_working_bytes: maximum_working_bytes,
                    max_ssd_bytes: maximum_storage_bytes,
                },
                fill,
            )
        } else {
            PersistentLiftedMerkleTree::<C>::write_from_rows(
                destination,
                &binding,
                &lde_column_log_sizes,
                pcs_config.preprocessed_lifting_log_size,
                fill,
            )
        };
        if let Some(error) = source_error {
            return Err(PersistentPreprocessedPcsTreeError::ColumnLde(error));
        }
        Ok(Self { tree: tree?, cache_metadata: cache.metadata().clone(), pcs_config })
    }

    /// Persists caller-supplied public LDE rows using the canonical cache
    /// layout. `expected_root` must be the existing PCS root for those rows;
    /// a row-source error or root mismatch rejects the artifact.
    ///
    /// The callback receives only canonical `(column, row)` coordinates within
    /// the verified LDE layout, so callers can stream rows without retaining a
    /// materialized [`CommitmentTreeProver`].
    pub fn persist_from_lde_rows<F>(
        destination: impl AsRef<std::path::Path>,
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
        expected_root: PersistentPcsHash<C>,
        value_at: F,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError>
    where
        F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
    {
        let (_, lde_column_log_sizes, binding) =
            static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        let tree = PersistentLiftedMerkleTree::<C>::write_from_rows(
            destination,
            &binding,
            &lde_column_log_sizes,
            pcs_config.preprocessed_lifting_log_size,
            value_at,
        )?;
        if tree.root() != expected_root {
            return Err(PersistentPreprocessedPcsTreeError::Layout(
                "persisted LDE tree root differs from the expected PCS root",
            ));
        }
        Ok(Self { tree, cache_metadata: cache.clone(), pcs_config })
    }

    /// Persists public LDE values and the exact existing lifted Merkle tree
    /// for a static preprocessed commitment tree.
    pub fn persist_from_commitment_tree<MC>(
        destination: impl AsRef<std::path::Path>,
        cache: &PersistentPreprocessedCacheMetadata,
        circuit: &PreprocessedCircuit,
        pcs_config: PcsConfig,
        commitment_tree: &CommitmentTreeProver<SimdBackend, MC>,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError>
    where
        MC: stwo::core::channel::MerkleChannel<H = C::MerkleHasher>,
        SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
    {
        let (ordered_ids, lde_column_log_sizes, _) =
            static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        verify_cache_matches_circuit(cache, circuit, &ordered_ids)?;
        if commitment_tree.polynomials.len() != ordered_ids.len()
            || commitment_tree
                .polynomials
                .iter()
                .map(|polynomial| polynomial.evals.domain.log_size())
                .ne(lde_column_log_sizes.iter().copied())
        {
            return Err(PersistentPreprocessedPcsTreeError::Layout(
                "preprocessed commitment tree layout does not match the verified cache",
            ));
        }
        Self::persist_from_lde_rows(
            destination,
            cache,
            pcs_config,
            commitment_tree.commitment_root(),
            |column, row| Ok(commitment_tree.polynomials[column].evals.values.at(row)),
        )
    }

    /// Opens a previously persisted tree after re-deriving its full public
    /// cache/PCS binding and checking its actual PCS root.
    ///
    /// The cache metadata must come from a separately verified persistent
    /// preprocessing cache. This admission path intentionally does not
    /// materialize a [`PreprocessedCircuit`]: opening an immutable public PCS
    /// artifact must not force a topology rebuild merely to recover its
    /// layout. `expected_root` remains a caller-supplied trusted profile
    /// value; neither a proof nor this artifact selects it.
    pub fn open_verified(
        root: impl AsRef<std::path::Path>,
        cache: &PersistentPreprocessedCacheMetadata,
        pcs_config: PcsConfig,
        expected_root: PersistentPcsHash<C>,
    ) -> Result<Self, PersistentPreprocessedPcsTreeError> {
        let (_, lde_column_log_sizes, binding) =
            static_tree_layout_from_cache_for::<C>(cache, pcs_config)?;
        let tree = PersistentLiftedMerkleTree::<C>::open_verified(
            root,
            &binding,
            expected_root,
            &lde_column_log_sizes,
            pcs_config.preprocessed_lifting_log_size,
        )?;
        Ok(Self { tree, cache_metadata: cache.clone(), pcs_config })
    }

    pub fn root(&self) -> PersistentPcsHash<C> {
        self.tree.root()
    }

    /// Returns whether this tree was opened or produced for exactly this
    /// verified preprocessing-cache identity. This is additional admission
    /// binding; the PCS root remains the only transcript commitment.
    pub fn is_bound_to_cache(&self, cache: &PersistentPreprocessedCacheMetadata) -> bool {
        &self.cache_metadata == cache
    }

    pub fn is_bound_to_cache_and_config(
        &self,
        cache: &PersistentPreprocessedCacheMetadata,
        config: PcsConfig,
    ) -> bool {
        self.is_bound_to_cache(cache) && self.pcs_config == config
    }

    /// Opens the bounded, authenticated public LDE reader used by the
    /// existing persisted PCS tree. The caller can page static LDE values
    /// without materializing the whole tree; this does not expose witness or
    /// blinding data and does not replace the PCS commitment.
    pub fn open_lde_value_reader(
        &self,
    ) -> Result<PersistentM31ValueReader, PersistentMerkleTreeError> {
        self.tree.open_value_reader()
    }

    /// Opens an authenticated bounded page source for exactly the requested
    /// static columns.  The full manifest order is checked before it is used
    /// as a global AIR index, and the reader's LDE layout must be identical to
    /// the persisted PCS layout.
    pub fn open_composition_pages(
        &self,
        cache: &PersistentPreprocessedCacheMetadata,
        ordered_column_ids: &[PreProcessedColumnId],
        selected_column_ids: &[PreProcessedColumnId],
    ) -> Result<PersistentPreprocessedCompositionPages, PersistentPreprocessedPcsTreeError> {
        if !self.is_bound_to_cache(cache)
            || ordered_column_ids.len() != cache.columns.len()
            || ordered_column_ids.iter().zip(&cache.columns).any(|(id, cached)| id != &cached.id)
        {
            return Err(PersistentPreprocessedPcsTreeError::Layout(
                "persistent composition page source does not match the verified cache manifest",
            ));
        }
        if selected_column_ids.is_empty() {
            return Err(PersistentPreprocessedPcsTreeError::Layout(
                "persistent composition page source has no selected columns",
            ));
        }
        let mut selected_columns = HashSet::with_capacity(selected_column_ids.len());
        for id in selected_column_ids {
            let index = ordered_column_ids.iter().position(|candidate| candidate == id).ok_or(
                PersistentPreprocessedPcsTreeError::Layout(
                    "persistent composition selected column is absent from the verified manifest",
                ),
            )?;
            if !selected_columns.insert(index) {
                return Err(PersistentPreprocessedPcsTreeError::Layout(
                    "persistent composition selected columns are not unique",
                ));
            }
        }
        let reader = self.open_lde_value_reader()?;
        let column_log_sizes = reader.column_log_sizes().to_vec();
        if column_log_sizes.as_slice() != self.tree.column_log_sizes()
            || column_log_sizes.len() != ordered_column_ids.len()
        {
            return Err(PersistentPreprocessedPcsTreeError::Layout(
                "persistent composition reader layout differs from the PCS tree",
            ));
        }
        Ok(PersistentPreprocessedCompositionPages { reader, selected_columns, column_log_sizes })
    }

    pub fn decommit(
        &self,
        query_positions: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<C::MerkleHasher>),
        PersistentMerkleTreeError,
    > {
        self.tree.decommit(query_positions)
    }
}

impl<C: PersistentMerkleHashCodec> CommitmentTreeStorage<C::MerkleHasher>
    for PersistentPreprocessedPcsTreeFor<C>
{
    fn root(&self) -> PersistentPcsHash<C> {
        PersistentPreprocessedPcsTreeFor::<C>::root(self)
    }

    fn lifting_log_size(&self) -> u32 {
        self.tree.lifting_log_size()
    }

    fn column_log_sizes(&self) -> &[u32] {
        self.tree.column_log_sizes()
    }

    fn decommit(
        &self,
        query_positions: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<C::MerkleHasher>),
        CommitmentTreeStorageError,
    > {
        PersistentPreprocessedPcsTreeFor::<C>::decommit(self, query_positions)
            .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))
    }
}

#[cfg(test)]
fn static_tree_layout_from_cache(
    cache: &PersistentPreprocessedCacheMetadata,
    pcs_config: PcsConfig,
) -> Result<(Vec<PreProcessedColumnId>, Vec<u32>, Vec<u8>), PersistentPreprocessedPcsTreeError> {
    static_tree_layout_from_cache_for::<Blake2sPersistentMerkleCodec>(cache, pcs_config)
}

fn static_tree_layout_from_cache_for<C: PersistentMerkleHashCodec>(
    cache: &PersistentPreprocessedCacheMetadata,
    pcs_config: PcsConfig,
) -> Result<(Vec<PreProcessedColumnId>, Vec<u32>, Vec<u8>), PersistentPreprocessedPcsTreeError> {
    if cache.format_version == 0 || cache.columns.is_empty() {
        return Err(PersistentPreprocessedPcsTreeError::Layout(
            "verified cache metadata has an invalid static layout",
        ));
    }
    let static_source_log_size = static_preprocessed_source_log_size(cache)
        .map_err(PersistentPreprocessedTreeBindingError::from)?;
    validate_persistent_preprocessed_lde_capability(static_source_log_size, pcs_config)
        .map_err(PersistentPreprocessedTreeBindingError::from)?;
    let mut ids = HashSet::with_capacity(cache.columns.len());
    if cache.columns.iter().any(|column| {
        column.id.id.is_empty()
            || !ids.insert(column.id.id.as_str())
            || canonical_log_size(column.len).is_err()
    }) {
        return Err(PersistentPreprocessedPcsTreeError::Layout(
            "verified cache columns are not canonical",
        ));
    }
    let ordered_ids = cache.columns.iter().map(|column| column.id.clone()).collect::<Vec<_>>();

    let lde_column_log_sizes = cache
        .columns
        .iter()
        .map(|column| {
            let source_log_size = canonical_log_size(column.len)?;
            source_log_size
                .checked_add(pcs_config.fri_config.log_blowup_factor)
                .ok_or(PersistentPreprocessedTreeBindingError::Layout("LDE column size overflows"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let binding = persistent_preprocessed_tree_binding_for::<C>(
        cache,
        &ordered_ids,
        &lde_column_log_sizes,
        pcs_config,
    )?;
    Ok((ordered_ids, lde_column_log_sizes, binding))
}

fn verify_cache_matches_circuit(
    cache: &PersistentPreprocessedCacheMetadata,
    circuit: &PreprocessedCircuit,
    ordered_ids: &[PreProcessedColumnId],
) -> Result<(), PersistentPreprocessedPcsTreeError> {
    if cache.n_vars != circuit.n_vars
        || cache.first_permutation_row != circuit.first_permutation_row
        || cache.n_outputs != circuit.n_outputs
        || cache.trace_log_size != circuit.trace_log_size()
        || ordered_ids.len() != cache.columns.len()
        || ordered_ids.iter().zip(&cache.columns).any(|(id, cached)| {
            id != &cached.id || circuit.preprocessed_trace.column_len(id) != cached.len
        })
    {
        return Err(PersistentPreprocessedPcsTreeError::Layout(
            "verified cache metadata does not match the supplied static circuit",
        ));
    }
    Ok(())
}

fn canonical_log_size(length: usize) -> Result<u32, PersistentPreprocessedTreeBindingError> {
    if length == 0 || !length.is_power_of_two() {
        return Err(PersistentPreprocessedTreeBindingError::Layout(
            "cache column length is not a nonzero power of two",
        ));
    }
    Ok(length.trailing_zeros())
}

fn write_bytes(
    destination: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), PersistentPreprocessedTreeBindingError> {
    write_u32(
        destination,
        u32::try_from(bytes.len())
            .map_err(|_| PersistentPreprocessedTreeBindingError::CountDoesNotFitU32)?,
    );
    destination.extend_from_slice(bytes);
    Ok(())
}

fn write_usize(
    destination: &mut Vec<u8>,
    value: usize,
) -> Result<(), PersistentPreprocessedTreeBindingError> {
    write_u64(
        destination,
        u64::try_from(value)
            .map_err(|_| PersistentPreprocessedTreeBindingError::CountDoesNotFitU32)?,
    );
    Ok(())
}

fn write_u32(destination: &mut Vec<u8>, value: u32) {
    destination.extend_from_slice(&value.to_le_bytes());
}

fn write_u64(destination: &mut Vec<u8>, value: u64) {
    destination.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use circuit_common::preprocessed::PersistentPreprocessedColumnMetadata;
    use stwo::core::fri::FriConfig;
    use stwo::core::poly::circle::MAX_CIRCLE_DOMAIN_LOG_SIZE;
    use stwo::prover::PreprocessedColumnPageProvider;

    use super::*;

    fn id(value: &str) -> PreProcessedColumnId {
        PreProcessedColumnId { id: value.to_owned() }
    }

    fn cache_metadata() -> PersistentPreprocessedCacheMetadata {
        PersistentPreprocessedCacheMetadata {
            format_version: 3,
            binding_digest: [7; 48],
            content_digest: [9; 48],
            n_vars: 128,
            first_permutation_row: 64,
            n_outputs: 2,
            trace_log_size: 5,
            columns: vec![
                PersistentPreprocessedColumnMetadata {
                    id: id("left"),
                    len: 8,
                    payload_bytes: 32,
                    digest: [1; 48],
                },
                PersistentPreprocessedColumnMetadata {
                    id: id("right"),
                    len: 16,
                    payload_bytes: 64,
                    digest: [2; 48],
                },
            ],
        }
    }

    fn pcs_config() -> PcsConfig {
        PcsConfig::from_fri_and_lifting_size(FriConfig::new(10, 2, 2, 7, 1), 6)
    }

    #[test]
    fn binding_is_stable_and_binds_cache_and_pcs_parameters() {
        let cache = cache_metadata();
        let ids = [id("left"), id("right")];
        let column_log_sizes = [5, 6];
        let binding =
            persistent_preprocessed_tree_binding(&cache, &ids, &column_log_sizes, pcs_config())
                .unwrap();
        assert_eq!(
            binding,
            persistent_preprocessed_tree_binding(&cache, &ids, &column_log_sizes, pcs_config())
                .unwrap()
        );

        let mut changed_cache = cache.clone();
        changed_cache.content_digest[0] ^= 1;
        assert_ne!(
            binding,
            persistent_preprocessed_tree_binding(
                &changed_cache,
                &ids,
                &column_log_sizes,
                pcs_config(),
            )
            .unwrap()
        );

        let changed_config =
            PcsConfig::from_fri_and_lifting_size(FriConfig::new(11, 2, 2, 7, 1), 6);
        assert_ne!(
            binding,
            persistent_preprocessed_tree_binding(&cache, &ids, &column_log_sizes, changed_config,)
                .unwrap()
        );
    }

    #[test]
    fn binding_rejects_noncanonical_layout() {
        let cache = cache_metadata();
        assert!(matches!(
            persistent_preprocessed_tree_binding(
                &cache,
                &[id("right"), id("left")],
                &[5, 6],
                pcs_config(),
            ),
            Err(PersistentPreprocessedTreeBindingError::Layout(_))
        ));
        assert!(matches!(
            persistent_preprocessed_tree_binding(
                &cache,
                &[id("left"), id("right")],
                &[4, 6],
                pcs_config(),
            ),
            Err(PersistentPreprocessedTreeBindingError::Layout(_))
        ));
    }

    #[test]
    fn binding_uses_largest_static_column_not_dynamic_trace_size() {
        let mut cache = cache_metadata();
        cache.trace_log_size = 30;
        let ids = [id("left"), id("right")];
        assert!(persistent_preprocessed_tree_binding(&cache, &ids, &[5, 6], pcs_config()).is_ok());
    }

    #[test]
    fn static_tree_layout_uses_the_canonical_static_column_lengths() {
        let cache = cache_metadata();
        let (ids, lde_log_sizes, _) = static_tree_layout_from_cache(&cache, pcs_config()).unwrap();
        assert_eq!(ids, vec![id("left"), id("right")]);
        assert_eq!(lde_log_sizes, vec![5, 6]);
    }

    #[test]
    fn binding_rejects_an_unrepresentable_largest_static_column_before_tree_storage_is_opened() {
        let mut cache = cache_metadata();
        cache.trace_log_size = 30;
        cache.columns[1].len = 1_usize << 30;
        let ids = [id("left"), id("right")];
        let config = PcsConfig::from_fri_and_lifting_size(FriConfig::new(10, 2, 2, 7, 1), 32);
        assert_eq!(
            persistent_preprocessed_tree_binding(&cache, &ids, &[5, 32], config),
            Err(PersistentPreprocessedTreeBindingError::Capability(
                PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
                    source_log_size: 30,
                    log_blowup_factor: 2,
                    lde_log_size: 32,
                    maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
                }
            ))
        );
    }

    #[test]
    fn static_tree_layout_rejects_an_unrepresentable_largest_static_column() {
        let mut cache = cache_metadata();
        cache.trace_log_size = 30;
        cache.columns[1].len = 1_usize << 30;
        let config = PcsConfig::from_fri_and_lifting_size(FriConfig::new(10, 2, 2, 7, 1), 32);
        assert!(matches!(
            static_tree_layout_from_cache(&cache, config),
            Err(PersistentPreprocessedPcsTreeError::Binding(
                PersistentPreprocessedTreeBindingError::Capability(
                    PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
                        source_log_size: 30,
                        log_blowup_factor: 2,
                        lde_log_size: 32,
                        maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
                    }
                )
            ))
        ));
    }

    #[test]
    fn lde_row_constructor_binds_layout_and_expected_root() {
        let cache = cache_metadata();
        let (_, lde_log_sizes, binding) =
            static_tree_layout_from_cache(&cache, pcs_config()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let reference_root = directory.path().join("reference");
        let reference = PersistentBlake2sMerkleTree::write_from_rows(
            &reference_root,
            &binding,
            &lde_log_sizes,
            pcs_config().preprocessed_lifting_log_size,
            |column, row| {
                Ok(BaseField::from_u32_unchecked(
                    (column as u32).wrapping_mul(1000).wrapping_add(row as u32),
                ))
            },
        )
        .unwrap();

        let persisted = PersistentPreprocessedPcsTree::persist_from_lde_rows(
            directory.path().join("streamed"),
            &cache,
            pcs_config(),
            reference.root(),
            |column, row| {
                Ok(BaseField::from_u32_unchecked(
                    (column as u32).wrapping_mul(1000).wrapping_add(row as u32),
                ))
            },
        )
        .unwrap();
        assert_eq!(persisted.root(), reference.root());

        assert!(matches!(
            PersistentPreprocessedPcsTree::persist_from_lde_rows(
                directory.path().join("wrong-root"),
                &cache,
                pcs_config(),
                reference.root(),
                |column, row| {
                    Ok(BaseField::from_u32_unchecked(
                        (column as u32).wrapping_mul(1000).wrapping_add(row as u32).wrapping_add(1),
                    ))
                },
            ),
            Err(PersistentPreprocessedPcsTreeError::Layout(_))
        ));
        assert!(matches!(
            PersistentPreprocessedPcsTree::persist_from_lde_rows(
                directory.path().join("source-error"),
                &cache,
                pcs_config(),
                reference.root(),
                |_, _| Err(PersistentMerkleTreeError::QueryOutOfRange),
            ),
            Err(PersistentPreprocessedPcsTreeError::Storage(
                PersistentMerkleTreeError::QueryOutOfRange
            ))
        ));
    }

    #[test]
    fn composition_pages_follow_the_bound_manifest_and_reject_corruption() {
        let cache = cache_metadata();
        let ids = cache.columns.iter().map(|column| column.id.clone()).collect::<Vec<_>>();
        let (_, lde_log_sizes, binding) =
            static_tree_layout_from_cache(&cache, pcs_config()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let tree_root = directory.path().join("tree");
        let tree = PersistentBlake2sMerkleTree::write_from_rows(
            &tree_root,
            &binding,
            &lde_log_sizes,
            pcs_config().preprocessed_lifting_log_size,
            |column, row| {
                Ok(BaseField::from_u32_unchecked(
                    (column as u32).wrapping_mul(1000).wrapping_add(row as u32),
                ))
            },
        )
        .unwrap();
        let persistent = PersistentPreprocessedPcsTreeFor {
            tree,
            cache_metadata: cache.clone(),
            pcs_config: pcs_config(),
        };

        let mut pages = persistent.open_composition_pages(&cache, &ids, &[id("left")]).unwrap();
        assert!(pages.supports_columns(&[0]));
        assert!(!pages.supports_columns(&[1]));
        assert_eq!(pages.column_log_size(0).unwrap(), lde_log_sizes[0]);
        assert_eq!(
            pages.read_page(&[0], 3..8).unwrap(),
            vec![(3..8).map(BaseField::from_u32_unchecked).collect::<Vec<BaseField>>(),]
        );
        drop(pages);

        let mut wrong_ids = ids.clone();
        wrong_ids.swap(0, 1);
        assert!(matches!(
            persistent.open_composition_pages(&cache, &wrong_ids, &[id("left")]),
            Err(PersistentPreprocessedPcsTreeError::Layout(_))
        ));

        let value_path = tree_root.join("values-0.bin");
        let mut bytes = std::fs::read(&value_path).unwrap();
        bytes[0] ^= 1;
        std::fs::write(value_path, bytes).unwrap();
        let mut corrupted = persistent.open_composition_pages(&cache, &ids, &[id("left")]).unwrap();
        assert!(matches!(
            corrupted.read_page(&[0], 0..1),
            Err(PreprocessedColumnPageError::Source(_))
        ));
    }

    #[test]
    fn static_cache_cap_matches_full_roots_decommitments_oods_and_reopen() {
        use circuit_common::N_RESERVED;
        use circuits::context::Context;
        use circuits::ivalue::NoValue;
        use stwo::core::channel::Blake2sM31Channel;
        use stwo::core::circle::CirclePoint;
        use stwo::core::fields::qm31::SecureField;
        use stwo::core::poly::circle::CanonicCoset;
        use stwo::prover::poly::circle::PolyOps;

        let parent =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/static-cap-tests");
        std::fs::create_dir_all(&parent).unwrap();
        let directory = tempfile::Builder::new().prefix("case-").tempdir_in(parent).unwrap();
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        let preprocessed = PreprocessedCircuit::preprocess_circuit_owned(context.finalize(false));
        let cache = preprocessed
            .persist_static_preprocessing(directory.path().join("cache"), b"static-cap-cache/v1")
            .unwrap();
        drop(preprocessed);
        let maximum_bytes = 64 * 1024 * 1024;
        for blowup in [1, 2] {
            let config = PcsConfig::from_fri_and_trace_size(
                FriConfig::new(0, 0, blowup, 1, 1),
                cache.metadata().trace_log_size,
            );
            let twiddles = SimdBackend::precompute_twiddles(
                CanonicCoset::new(config.preprocessed_lifting_log_size).half_coset(),
            );
            let full_plan =
                PersistentPreprocessedPcsTree::resource_plan(cache.metadata(), config, &twiddles)
                    .unwrap();
            let cap_plan = PersistentPreprocessedPcsTree::resource_plan_with_cap(
                cache.metadata(),
                config,
                &twiddles,
                2,
            )
            .unwrap();
            assert_eq!(cap_plan.storage.lde_value_bytes, full_plan.storage.lde_value_bytes);
            assert!(cap_plan.storage.merkle_layer_bytes < full_plan.storage.merkle_layer_bytes);
            let full = PersistentPreprocessedPcsTree::persist_from_preprocessing_cache(
                directory.path().join(format!("full-{blowup}")),
                &cache,
                config,
                &twiddles,
                maximum_bytes,
                full_plan.storage.storage_upper_bound_bytes,
            )
            .unwrap();
            let cap_path = directory.path().join(format!("cap-{blowup}"));
            let cap = PersistentPreprocessedPcsTree::persist_from_preprocessing_cache_with_cap(
                &cap_path,
                &cache,
                config,
                &twiddles,
                maximum_bytes,
                cap_plan.storage.storage_upper_bound_bytes,
                2,
            )
            .unwrap();
            assert_eq!(cap.root(), full.root());
            assert!(cap.is_bound_to_cache(cache.metadata()));
            let queries = [0, 1, 7, (1usize << config.preprocessed_lifting_log_size) - 1];
            let (full_values, full_decommitment) = full.decommit(&queries).unwrap();
            let (cap_values, cap_decommitment) = cap.decommit(&queries).unwrap();
            assert_eq!(cap_values, full_values);
            assert_eq!(
                cap_decommitment.decommitment.hash_witness,
                full_decommitment.decommitment.hash_witness
            );
            assert_eq!(cap_decommitment.aux.all_node_values, full_decommitment.aux.all_node_values);
            let reopened = PersistentPreprocessedPcsTree::open_verified(
                &cap_path,
                cache.metadata(),
                config,
                full.root(),
            )
            .unwrap();
            let mut full_reader = full.open_lde_value_reader().unwrap();
            let mut cap_reader = reopened.open_lde_value_reader().unwrap();
            let point =
                CirclePoint::<SecureField>::get_random_point(&mut Blake2sM31Channel::default());
            for column in 0..cache.metadata().columns.len() {
                assert_eq!(
                    cap_reader.barycentric_eval_at_point(column, point).unwrap(),
                    full_reader.barycentric_eval_at_point(column, point).unwrap()
                );
            }
            for (suffix, working, storage) in
                [("ram", 0, maximum_bytes as u64), ("ssd", maximum_bytes, 0)]
            {
                let destination = directory.path().join(format!("rejected-{suffix}-{blowup}"));
                assert!(
                    PersistentPreprocessedPcsTree::persist_from_preprocessing_cache_with_cap(
                        &destination,
                        &cache,
                        config,
                        &twiddles,
                        working,
                        storage,
                        2,
                    )
                    .is_err()
                );
                assert!(!destination.exists());
            }
            let value_path = cap_path.join("values-0.bin");
            let mut bytes = std::fs::read(&value_path).unwrap();
            bytes[0] ^= 1;
            std::fs::write(value_path, bytes).unwrap();
            assert!(
                PersistentPreprocessedPcsTree::open_verified(
                    &cap_path,
                    cache.metadata(),
                    config,
                    full.root()
                )
                .is_err()
            );
        }
    }
}
