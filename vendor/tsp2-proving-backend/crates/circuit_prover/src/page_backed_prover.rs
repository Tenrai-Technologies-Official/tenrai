use std::ops::Range;
use std::path::Path;
use std::sync::Mutex;

use stwo::core::fields::m31::BaseField;
use stwo::prover::vcs_lifted::persistent::{
    MAX_VALUE_PAGE_ROWS, OodsWeightCache, PersistentM31ValueReader,
};
use stwo::prover::{PreprocessedColumnPageError, PreprocessedColumnPageProvider};
use stwo_constraint_framework::TransactionPrivateLogupStoreBudget;

use super::*;
use crate::witness::paged_columns::{
    TracePcsBudget, persist_trace_columns, persist_trace_columns_with_cap, trace_pcs_plan,
    trace_pcs_plan_with_cap,
};
use crate::witness::trace::{
    PreparedPagedBaseTrace, PreparedPagedInteractionTrace, PrivateTraceAttemptDirectory,
    prepare_paged_interaction_trace,
};

#[derive(Clone, Copy, Debug)]
pub struct PageBackedProverBudget {
    pub maximum_working_bytes: usize,
    pub maximum_private_pcs_bytes: u64,
    pub maximum_native_polynomial_bytes: usize,
    pub maximum_oods_weight_cache_bytes: usize,
    pub interaction: TransactionPrivateLogupStoreBudget,
}

#[derive(Clone, Copy, Debug)]
pub struct PagedOutputStorageBudget {
    pub maximum_composition_bytes: u64,
    pub maximum_fri_bytes: u64,
    pub merkle_cap_log_size: u32,
}

/// Checks the unchanged FRI output allocation before preparing a witness.
/// Input paging does not make that existing allocation disappear.
pub fn validate_page_backed_working_budget(
    config: PcsConfig,
    maximum_working_bytes: usize,
) -> Result<(), CommitmentTreeStorageError> {
    if config.trace_lifting_log_size > 30 {
        return Err(storage("the selected private PCS domain is not representable"));
    }
    let rows = 1_usize
        .checked_shl(config.trace_lifting_log_size)
        .ok_or_else(|| storage("FRI output size overflows"))?;
    let fri_bytes = rows
        .checked_mul(std::mem::size_of::<QM31>())
        .ok_or_else(|| storage("FRI output size overflows"))?;
    if fri_bytes > maximum_working_bytes {
        return Err(storage(format!(
            "the current FRI quotient output alone needs {fri_bytes} bytes; working limit is \
             {maximum_working_bytes}"
        )));
    }
    Ok(())
}

/// Uses the existing circuit transcript and STARK with page-backed trees 0/1/2.
/// `prepared` owns no witness-value view; the caller can release that memory
/// before allocating the full-domain twiddles.
pub fn prove_circuit_with_prepared_paged_sources_with_channel<MC, C>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    source: &PersistentPreprocessedTraceSource<'_>,
    static_tree: &PersistentPreprocessedPcsTreeFor<C>,
    prepared: PreparedPagedBaseTrace<'_>,
    private_destination: impl AsRef<Path>,
    config: PcsConfig,
    budget: PageBackedProverBudget,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_paged_inner::<MC, C>(
        base_column_pool,
        twiddles,
        source,
        static_tree,
        prepared,
        private_destination.as_ref(),
        config,
        budget,
        None,
    )
}

pub fn prove_circuit_with_prepared_paged_output_with_channel<MC, C>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    source: &PersistentPreprocessedTraceSource<'_>,
    static_tree: &PersistentPreprocessedPcsTreeFor<C>,
    prepared: PreparedPagedBaseTrace<'_>,
    private_destination: impl AsRef<Path>,
    config: PcsConfig,
    budget: PageBackedProverBudget,
    output_budget: PagedOutputStorageBudget,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_paged_inner::<MC, C>(
        base_column_pool,
        twiddles,
        source,
        static_tree,
        prepared,
        private_destination.as_ref(),
        config,
        budget,
        Some(output_budget),
    )
}

fn prove_paged_inner<MC, C>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    source: &PersistentPreprocessedTraceSource<'_>,
    static_tree: &PersistentPreprocessedPcsTreeFor<C>,
    prepared: PreparedPagedBaseTrace<'_>,
    private_destination: &Path,
    config: PcsConfig,
    budget: PageBackedProverBudget,
    output_budget: Option<PagedOutputStorageBudget>,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    let _span = tracing::info_span!("Prove paged circuit", class = "PagedCircuit").entered();
    if output_budget.is_none() {
        validate_page_backed_working_budget(config, budget.maximum_working_bytes)?;
    }
    if &prepared.cache_metadata != source.cache.metadata()
        || !static_tree.is_bound_to_cache_and_config(source.cache.metadata(), config)
    {
        return Err(
            storage("prepared witness and PCS do not share the selected circuit cache").into()
        );
    }
    let expected_static_logs = source
        .cache
        .metadata()
        .columns
        .iter()
        .map(|column| column.len.ilog2() + config.fri_config.log_blowup_factor)
        .collect::<Vec<_>>();
    if stwo::prover::CommitmentTreeStorage::column_log_sizes(static_tree) != expected_static_logs
        || stwo::prover::CommitmentTreeStorage::lifting_log_size(static_tree)
            != config.preprocessed_lifting_log_size
    {
        return Err(storage("static PCS layout differs from the selected proof parameters").into());
    }
    let root = private_destination;
    if root.exists() {
        return Err(storage("private PCS attempt destination already exists").into());
    }
    let full_twiddle_bytes = twiddles
        .twiddles
        .len()
        .checked_add(twiddles.itwiddles.len())
        .and_then(|length| length.checked_mul(4))
        .ok_or_else(|| storage("twiddle size overflows"))?;
    let fri_output_bytes = (1_usize << config.trace_lifting_log_size)
        .checked_mul(std::mem::size_of::<QM31>())
        .and_then(|bytes| bytes.checked_add(full_twiddle_bytes))
        .and_then(|bytes| bytes.checked_add(budget.maximum_oods_weight_cache_bytes))
        .ok_or_else(|| storage("FRI and twiddle size overflows"))?;
    if output_budget.is_none() && fri_output_bytes > budget.maximum_working_bytes {
        return Err(storage(
            "FRI output, retained twiddles and OODS weights exceed the working limit",
        )
        .into());
    }
    let base_plan = if let Some(output) = output_budget {
        trace_pcs_plan_with_cap::<C>(
            &prepared.columns,
            config,
            twiddles,
            output.merkle_cap_log_size,
        )?
    } else {
        trace_pcs_plan::<C>(&prepared.columns, config, twiddles)?
    };
    let remaining_pcs_bytes = budget
        .maximum_private_pcs_bytes
        .checked_sub(base_plan.storage_bytes)
        .ok_or_else(|| storage("base PCS exceeds the private SSD budget"))?;
    let mut static_pages = static_tree
        .open_composition_pages(
            source.cache.metadata(),
            source.preprocessed_column_ids(),
            source.preprocessed_column_ids(),
        )
        .map_err(storage)?;
    let oods_weights =
        Arc::new(Mutex::new(OodsWeightCache::new(budget.maximum_oods_weight_cache_bytes)));
    let mut static_lde = static_tree.open_lde_value_reader().map_err(storage)?;
    static_lde.set_shared_oods_weight_cache(Arc::clone(&oods_weights));

    let private_pcs_directory = PrivateTraceAttemptDirectory::create(root)?;
    let root = private_pcs_directory.path();
    let PreparedPagedBaseTrace {
        claim,
        component_log_sizes,
        columns,
        interaction_generator,
        nonsecret_context,
        directory_guard: private_base_directory,
        ..
    } = prepared;
    let channel = &mut MC::C::default();
    let channel_salt = 0_u32;
    channel.mix_felts(&[channel_salt.into()]);
    config.fri_config.mix_into(channel);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::with_memory_pool(
        config,
        twiddles,
        base_column_pool,
    );
    scheme.set_store_polynomials_coefficients();
    let preprocessed_root = static_tree.root();
    scheme.commit_tree(
        MaybeOwned::Owned(CommitmentTreeProver::<SimdBackend, MC>::from_external_storage(
            Box::new(static_tree.clone()),
        )?),
        channel,
    );
    scheme.attach_paged_lde(0, Box::new(static_lde))?;

    let circuit_hash = compute_circuit_hash::<MC::H>(
        &component_log_sizes,
        config.fri_config.log_blowup_factor,
        preprocessed_root,
    );
    MC::mix_hash(channel, circuit_hash);
    claim.mix_into(channel);
    let mut binding = Vec::from(b"TSP2/PRIVATE-PCS-ATTEMPT/BASE/V1".as_slice());
    binding.extend_from_slice(&source.cache.metadata().content_digest);
    binding.extend_from_slice(&nonsecret_context);
    let base_commit_span =
        tracing::info_span!("Commit paged witness trace", class = "BaseTraceCommit").entered();
    let persist =
        |destination: std::path::PathBuf, binding: &[u8], columns, maximum_storage_bytes| {
            let trace_budget = TracePcsBudget {
                maximum_working_bytes: budget.maximum_working_bytes,
                maximum_storage_bytes,
            };
            if let Some(output) = output_budget {
                persist_trace_columns_with_cap::<C>(
                    destination,
                    binding,
                    columns,
                    config,
                    twiddles,
                    trace_budget,
                    output.merkle_cap_log_size,
                )
            } else {
                persist_trace_columns::<C>(
                    destination,
                    binding,
                    columns,
                    config,
                    twiddles,
                    trace_budget,
                )
            }
        };
    let base_tree =
        persist(root.join("base-pcs"), &binding, columns, budget.maximum_private_pcs_bytes)
            .map_err(|error| storage(format!("base PCS publication: {error}")))?;
    let mut base_lde = base_tree
        .open_value_reader_for_tree(1)
        .map_err(|error| storage(format!("base PCS LDE reader: {error}")))?;
    base_lde.set_shared_oods_weight_cache(Arc::clone(&oods_weights));
    let base_composition = base_tree
        .open_value_reader_for_tree(1)
        .map_err(|error| storage(format!("base PCS composition reader: {error}")))?;
    scheme.commit_tree(
        MaybeOwned::Owned(CommitmentTreeProver::<SimdBackend, MC>::from_external_storage(
            Box::new(base_tree),
        )?),
        channel,
    );
    scheme.attach_paged_lde(1, Box::new(base_lde))?;
    base_commit_span.exit();

    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow_nonce);
    let elements = CircuitInteractionElements::draw(channel);
    let interaction_span =
        tracing::info_span!("Build paged interaction trace", class = "InteractionTrace").entered();
    let PreparedPagedInteractionTrace { claim: interaction_claim, columns } =
        prepare_paged_interaction_trace(
            &component_log_sizes,
            interaction_generator,
            &elements,
            twiddles,
            &root.join("interaction"),
            &root.join("interaction-scratch"),
            budget.interaction,
            budget.maximum_native_polynomial_bytes,
        )?;
    // `prepare_paged_interaction_trace` consumes the only generators that
    // reference the base witness stores. Tree 1 already has its independently
    // persisted LDE values and composition reader, so retaining the raw base
    // stores through PCS/FRI would only duplicate private attempt storage.
    release_private_trace_directory(private_base_directory, "base trace")?;
    if lookup_sum(&claim, &interaction_claim, &elements) != QM31::zero() {
        return Err(storage("prepared witness does not satisfy the circuit lookup argument").into());
    }
    interaction_span.exit();
    interaction_claim.mix_into(channel);
    binding.clear();
    binding.extend_from_slice(b"TSP2/PRIVATE-PCS-ATTEMPT/INTERACTION/V1");
    binding.extend_from_slice(&source.cache.metadata().content_digest);
    binding.extend_from_slice(&nonsecret_context);
    let interaction_commit_span =
        tracing::info_span!("Commit paged interaction trace", class = "InteractionCommit")
            .entered();
    let interaction_tree =
        persist(root.join("interaction-pcs"), &binding, columns, remaining_pcs_bytes)
            .map_err(|error| storage(format!("interaction PCS publication: {error}")))?;
    let mut interaction_lde = interaction_tree
        .open_value_reader_for_tree(2)
        .map_err(|error| storage(format!("interaction PCS LDE reader: {error}")))?;
    interaction_lde.set_shared_oods_weight_cache(Arc::clone(&oods_weights));
    let interaction_composition = interaction_tree
        .open_value_reader_for_tree(2)
        .map_err(|error| storage(format!("interaction PCS composition reader: {error}")))?;
    scheme.commit_tree(
        MaybeOwned::Owned(CommitmentTreeProver::<SimdBackend, MC>::from_external_storage(
            Box::new(interaction_tree),
        )?),
        channel,
    );
    scheme.attach_paged_lde(2, Box::new(interaction_lde))?;
    interaction_commit_span.exit();
    let circuit_components = CircuitComponents::new(
        &elements,
        &interaction_claim,
        &component_log_sizes,
        source.preprocessed_column_ids(),
    );
    let components = circuit_components.component_provers();
    let mut pages = ThreeTreeCompositionPages {
        static_pages: &mut static_pages,
        dynamic: [base_composition, interaction_composition],
    };
    let stark_proof = if let Some(output) = output_budget {
        use crate::paged_composition_commit::{
            PrivateCompositionCommitBudget, PrivateCompositionCommitter,
        };
        use crate::private_fri::PrivateFriCommitter;
        use crate::private_proof_pages::PrivateProofPageStorage;
        let mut composition_storage = PrivateProofPageStorage::new(
            root.join("composition-pages"),
            nonsecret_context,
            output.maximum_composition_bytes,
        )?;
        let mut committer = PrivateCompositionCommitter::<C>::new(
            root.join("composition-pcs"),
            nonsecret_context,
            PrivateCompositionCommitBudget {
                maximum_working_bytes: budget.maximum_working_bytes,
                maximum_storage_bytes: output.maximum_composition_bytes,
                maximum_oods_weight_cache_bytes: budget.maximum_oods_weight_cache_bytes,
            },
            Arc::clone(&oods_weights),
        )?
        .with_merkle_cap(output.merkle_cap_log_size)?;
        let mut fri = PrivateFriCommitter::<C>::new(
            root.join("fri"),
            nonsecret_context,
            budget
                .maximum_working_bytes
                .checked_sub(full_twiddle_bytes)
                .and_then(|bytes| bytes.checked_sub(budget.maximum_oods_weight_cache_bytes))
                .and_then(|bytes| bytes.checked_sub(32 * 1024 * 1024))
                .ok_or_else(|| {
                    storage("retained twiddles and OODS data exhaust the working budget")
                })?,
            output.maximum_fri_bytes,
            output.merkle_cap_log_size,
        )?;
        let result = stwo::prover::prove_ex_with_paged_output::<SimdBackend, _>(
            &components,
            channel,
            scheme,
            true,
            &mut pages,
            stwo::prover::PagedProvingOutput {
                composition_storage: &mut composition_storage,
                composition_limits: stwo::prover::CompositionPageLimits {
                    max_page_rows: MAX_VALUE_PAGE_ROWS,
                    max_working_bytes: 32 * 1024 * 1024,
                    max_storage_bytes: output.maximum_composition_bytes,
                },
                composition_committer: &mut committer,
                fri: &mut fri,
            },
        )?;
        tracing::info!(
            peak_bytes = composition_storage.peak_bytes()?,
            "Private composition output storage"
        );
        result
    } else {
        prove_ex_with_preprocessed_pages::<SimdBackend, _>(
            &components,
            channel,
            scheme,
            true,
            &mut pages,
        )?
    };
    let weights = oods_weights.lock().map_err(|_| storage("the OODS weight cache was poisoned"))?;
    tracing::info!(
        hits = weights.hits(),
        misses = weights.misses(),
        resident_bytes = weights.resident_bytes(),
        "Paged OODS weight reuse"
    );
    drop(weights);
    drop(pages);
    Ok(CircuitProof {
        pcs_config: config,
        claim,
        interaction_pow_nonce,
        interaction_claim,
        stark_proof,
        channel_salt,
        circuit_hash,
    })
}

struct ThreeTreeCompositionPages<'a> {
    static_pages: &'a mut dyn PreprocessedColumnPageProvider,
    dynamic: [PersistentM31ValueReader; 2],
}

impl PreprocessedColumnPageProvider for ThreeTreeCompositionPages<'_> {
    fn supports_columns(&self, columns: &[usize]) -> bool {
        self.static_pages.supports_columns(columns)
    }
    fn max_page_rows(&self) -> usize {
        self.static_pages.max_page_rows().min(MAX_VALUE_PAGE_ROWS)
    }
    fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError> {
        self.static_pages.column_log_size(column)
    }
    fn read_page(
        &mut self,
        columns: &[usize],
        rows: Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
        self.static_pages.read_page(columns, rows)
    }
    fn requires_tree(&self, tree: usize) -> bool {
        tree <= 2
    }
    fn supports_tree_columns(&self, tree: usize, columns: &[usize]) -> bool {
        if tree == 0 {
            return self.supports_columns(columns);
        }
        self.dynamic.get(tree.wrapping_sub(1)).is_some_and(|reader| {
            columns.iter().all(|column| *column < reader.column_log_sizes().len())
        })
    }
    fn tree_column_log_size(
        &self,
        tree: usize,
        column: usize,
    ) -> Result<u32, PreprocessedColumnPageError> {
        if tree == 0 {
            return self.column_log_size(column);
        }
        self.dynamic
            .get(tree.wrapping_sub(1))
            .and_then(|reader| reader.column_log_sizes().get(column))
            .copied()
            .ok_or(PreprocessedColumnPageError::Layout("dynamic composition column is absent"))
    }
    fn read_tree_page(
        &mut self,
        tree: usize,
        columns: &[usize],
        rows: Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
        if tree == 0 {
            return self.read_page(columns, rows);
        }
        if rows.start > rows.end || rows.len() > self.max_page_rows() {
            return Err(PreprocessedColumnPageError::Layout(
                "dynamic composition page exceeds its limit",
            ));
        }
        let reader = self
            .dynamic
            .get_mut(tree.wrapping_sub(1))
            .ok_or(PreprocessedColumnPageError::Layout("dynamic composition tree is absent"))?;
        columns
            .iter()
            .map(|column| {
                PagedLdeColumns::read_page(reader, tree, *column, rows.clone())
                    .map_err(|error| PreprocessedColumnPageError::Source(error.to_string()))
            })
            .collect()
    }
}

fn storage(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(error.to_string())
}

fn release_private_trace_directory(
    directory: PrivateTraceAttemptDirectory,
    phase: &'static str,
) -> Result<(), CommitmentTreeStorageError> {
    let path = directory.path().to_owned();
    drop(directory);
    if path.exists() {
        return Err(storage(format!(
            "private {phase} cleanup did not remove its attempt directory"
        )));
    }
    tracing::info!(phase = phase, "Released private trace stores before later proof phases");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::release_private_trace_directory;
    use crate::witness::trace::PrivateTraceAttemptDirectory;

    #[test]
    fn releases_private_base_store_before_later_proof_phases() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("base-attempt");
        let directory = PrivateTraceAttemptDirectory::create(&path).unwrap();
        std::fs::create_dir(directory.path().join("raw")).unwrap();
        std::fs::write(directory.path().join("raw").join("page"), b"private").unwrap();

        release_private_trace_directory(directory, "base trace").unwrap();

        assert!(!path.exists());
    }
}
