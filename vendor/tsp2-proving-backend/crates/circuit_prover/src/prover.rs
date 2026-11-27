use std::sync::Arc;

use circuit_common::preprocessed::{
    PersistentPreprocessedCircuit, PreProcessedTrace, PreprocessedCircuit,
};
use circuit_common::{N_RESERVED, Qm31OpsTraceGenerator};
use circuit_verifier::circuit_claim::{CircuitInteractionElements, lookup_sum};
pub use circuit_verifier::circuit_proof::CircuitProof;
use circuit_verifier::statement::{INTERACTION_POW_BITS, all_circuit_components};
use circuit_verifier::verify::CircuitPublicData;
use circuits::blake::HashValue;
use circuits::context::ValuesView;
use circuits::wrappers::U32Wrapper;
use circuits_stark_verifier::proof::{Proof, ProofConfig};
use circuits_stark_verifier::proof_from_stark_proof::proof_from_stark_proof;
use num_traits::Zero;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::qm31::QM31;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sM31MerkleChannel, Blake2sMerkleHasher};
use stwo::core::vcs_lifted::{Hasher, MerkleHasherLifted};
pub use stwo::prover::backend::simd::SimdBackend;
pub use stwo::prover::mempool::BaseColumnPool;
use stwo::prover::pcs::quotient_ops::PagedLdeColumns;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::vcs_lifted::persistent::{
    Blake2sPersistentMerkleCodec, PersistentMerkleHashCodec,
};
use stwo::prover::{
    CommitmentSchemeProver, CommitmentTreeProver, CommitmentTreeStorageError,
    PreprocessedColumnPageProvider, ProvingError, prove_ex, prove_ex_with_preprocessed_pages,
};
use stwo_constraint_framework::PREPROCESSED_TRACE_IDX;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use tracing::{Level, span};

use crate::circuit_air::circuit_components::CircuitComponents;
use crate::circuit_hash::compute_circuit_hash;
use crate::persistent_preprocessed_tree::{
    PersistentPreprocessedPcsTree, PersistentPreprocessedPcsTreeFor,
};
use crate::witness::trace::{
    TraceGenerator, persistent_large_column_ids, write_interaction_trace, write_trace,
    write_trace_with_persistent_large_columns,
};

const COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND: u32 = 1;

#[path = "page_backed_prover.rs"]
mod page_backed;
pub use page_backed::{
    PageBackedProverBudget, PagedOutputStorageBudget,
    prove_circuit_with_prepared_paged_output_with_channel,
    prove_circuit_with_prepared_paged_sources_with_channel, validate_page_backed_working_budget,
};

#[cfg(test)]
#[path = "prover_test.rs"]
pub mod test;

pub fn prove_circuit_assignment<'values>(
    values: impl Into<ValuesView<'values>>,
    preprocessed_circuit: &PreprocessedCircuit,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<Blake2sMerkleHasher>, ProvingError> {
    prove_circuit_assignment_with_channel::<Blake2sM31MerkleChannel>(
        values,
        preprocessed_circuit,
        base_column_pool,
        pcs_config,
    )
}

pub fn prove_circuit_assignment_with_channel<'values, MC>(
    values: impl Into<ValuesView<'values>>,
    preprocessed_circuit: &PreprocessedCircuit,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    MC: MerkleChannel,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_circuit_assignment_with_local_preprocessed_root::<MC>(
        values,
        preprocessed_circuit,
        base_column_pool,
        pcs_config,
    )
    .map(|(proof, _)| proof)
}

/// Evidence of a root computed here from a locally supplied preprocessed trace.
///
/// This is not a network credential: it cannot be deserialized or constructed
/// from a proof. A verifier must still select and build its own trusted topology.
/// The shared trace binds the root to the exact locally supplied circuit while
/// avoiding a second commitment tree and its memory cost.
pub struct LocalPreprocessedRoot<H: MerkleHasherLifted> {
    root: H::Hash,
    trace: Arc<PreProcessedTrace>,
    first_permutation_row: usize,
    n_outputs: usize,
    pcs_config: PcsConfig,
}

/// The warm-prover view of a verified static preprocessing cache.
///
/// Eq and QM31 address/flag columns are absent from the retained raw trace and
/// replayed through verified readers during witness construction.
/// `preprocessed_column_ids` preserves the complete manifest order for AIR
/// location allocation. Static PCS values are read from the separately bound
/// persistent PCS tree during composition, OODS, quotients, and decommitment.
pub struct PersistentPreprocessedTraceSource<'cache> {
    cache: &'cache PersistentPreprocessedCircuit,
    preprocessed_circuit: PreprocessedCircuit,
    preprocessed_column_ids: Vec<PreProcessedColumnId>,
}

impl<'cache> PersistentPreprocessedTraceSource<'cache> {
    /// Creates one reusable warm trace source from an already verified cache.
    ///
    /// The cache is integrity-checked while the raw witness columns are
    /// loaded. Omitted columns are checked again by the bounded readers before
    /// either witness or interaction trace can be committed.
    pub fn from_verified_cache(
        cache: &'cache PersistentPreprocessedCircuit,
    ) -> Result<Self, circuit_common::preprocessed::PersistentPreprocessedCacheError> {
        let omitted = persistent_large_column_ids();
        let preprocessed_trace = cache.load_in_memory_except(&omitted)?;
        let metadata = cache.metadata();
        let preprocessed_column_ids =
            metadata.columns.iter().map(|column| column.id.clone()).collect::<Vec<_>>();
        let expected_retained_ids = preprocessed_column_ids
            .iter()
            .filter(|id| !omitted.contains(id))
            .cloned()
            .collect::<Vec<_>>();
        if preprocessed_trace.ids() != expected_retained_ids {
            return Err(
                circuit_common::preprocessed::PersistentPreprocessedCacheError::InvalidFormat(
                    "the retained persistent preprocessing columns do not match the manifest order",
                ),
            );
        }

        Ok(Self {
            cache,
            preprocessed_circuit: PreprocessedCircuit {
                preprocessed_trace,
                n_vars: metadata.n_vars,
                first_permutation_row: metadata.first_permutation_row,
                n_outputs: metadata.n_outputs,
            },
            preprocessed_column_ids,
        })
    }

    /// The complete manifest order used by the AIR, including bounded-replay
    /// columns that are intentionally absent from [`Self::preprocessed_circuit`].
    pub fn preprocessed_column_ids(&self) -> &[PreProcessedColumnId] {
        &self.preprocessed_column_ids
    }

    /// The retained raw static trace. It is intentionally incomplete and must
    /// only be paired with this source's complete manifest ID list and cache.
    pub fn retained_preprocessed_trace(&self) -> &Arc<PreProcessedTrace> {
        &self.preprocessed_circuit.preprocessed_trace
    }
}

impl<H: MerkleHasherLifted> LocalPreprocessedRoot<H> {
    /// Return the root only for the exact locally preprocessed trace, circuit
    /// metadata and commitment parameters used to compute it.
    pub fn root_for(
        &self,
        circuit: &PreprocessedCircuit,
        pcs_config: PcsConfig,
    ) -> Option<<H as Hasher>::Hash> {
        (Arc::ptr_eq(&self.trace, &circuit.preprocessed_trace)
            && self.first_permutation_row == circuit.first_permutation_row
            && self.n_outputs == circuit.n_outputs
            && self.pcs_config == pcs_config)
            .then_some(self.root)
    }
}

/// Prove while returning the root calculated from the local preprocessed
/// circuit, before its commitment tree is consumed. No proof field is used to
/// construct the returned evidence.
pub fn prove_circuit_assignment_with_local_preprocessed_root<'values, MC>(
    values: impl Into<ValuesView<'values>>,
    preprocessed_circuit: &PreprocessedCircuit,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: PcsConfig,
) -> Result<(CircuitProof<MC::H>, LocalPreprocessedRoot<MC::H>), ProvingError>
where
    MC: MerkleChannel,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    let values = values.into();
    // Precompute twiddles.
    // Account for blowup factor and for composition polynomial calculation (taking the max since
    // the composition polynomial is split prior to LDE).
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(
            preprocessed_circuit.trace_log_size()
                + std::cmp::max(
                    pcs_config.fri_config.log_blowup_factor,
                    COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND,
                ),
        )
        .circle_domain()
        .half_coset,
    );

    let preprocessed_trace = preprocessed_circuit.preprocessed_trace.get_trace::<SimdBackend>();
    let preprocessed_trace_polys = SimdBackend::interpolate_columns(preprocessed_trace, &twiddles);

    let store_polynomials_coefficients = true;
    let preprocessed_tree = CommitmentTreeProver::<SimdBackend, MC>::new(
        preprocessed_trace_polys,
        pcs_config.fri_config.log_blowup_factor,
        &twiddles,
        store_polynomials_coefficients,
        pcs_config.preprocessed_lifting_log_size,
        base_column_pool,
    );

    let local_root: LocalPreprocessedRoot<MC::H> = LocalPreprocessedRoot {
        root: preprocessed_tree.commitment_root(),
        trace: Arc::clone(&preprocessed_circuit.preprocessed_trace),
        first_permutation_row: preprocessed_circuit.first_permutation_row,
        n_outputs: preprocessed_circuit.n_outputs,
        pcs_config,
    };

    let proof = prove_circuit_with_precompute::<MC>(
        base_column_pool,
        &twiddles,
        preprocessed_circuit,
        MaybeOwned::Owned(preprocessed_tree),
        values,
        pcs_config,
    )?;
    Ok((proof, local_root))
}

pub fn prove_circuit_with_precompute<'a, 'values, MC>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_circuit: &PreprocessedCircuit,
    preprocessed_tree: MaybeOwned<'a, CommitmentTreeProver<SimdBackend, MC>>,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    MC: MerkleChannel,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_circuit_with_precompute_inner(
        base_column_pool,
        twiddles,
        preprocessed_circuit,
        preprocessed_tree,
        None,
        None,
        None,
        None,
        values,
        pcs_config,
    )
}

/// Proves with an existing preprocessed tree whose public LDE quotient input
/// is read from a verified, bounded page source. The retained tree still
/// supplies the static trace for composition and OODS until those paths also
/// have a page-aware source; this function only changes the post-composition
/// quotient source.
pub fn prove_circuit_with_precompute_and_paged_preprocessed_lde<'a, 'values, MC>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_circuit: &PreprocessedCircuit,
    preprocessed_tree: MaybeOwned<'a, CommitmentTreeProver<SimdBackend, MC>>,
    preprocessed_paged_lde: Box<dyn PagedLdeColumns>,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    MC: MerkleChannel,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_circuit_with_precompute_inner(
        base_column_pool,
        twiddles,
        preprocessed_circuit,
        preprocessed_tree,
        None,
        Some(preprocessed_paged_lde),
        None,
        None,
        values,
        pcs_config,
    )
}

/// Proves against the verified persistent static PCS tree while replaying the
/// static trace from the separately verified persistent preprocessing cache.
///
/// The two public artifacts are cross-bound by the exact existing PCS root:
/// the persisted PCS tree was opened against the cache metadata, and its root
/// is mixed into the existing transcript. This remains the existing proof
/// system and proof format. The per-proof object contains no resident static
/// PCS polynomials; all static OODS, quotient, decommitment, and composition
/// reads use the checked persistent tree.
pub fn prove_circuit_with_persistent_preprocessed_sources<'cache, 'values>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_source: &PersistentPreprocessedTraceSource<'cache>,
    persistent_pcs_tree: &PersistentPreprocessedPcsTree,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<Blake2sMerkleHasher>, ProvingError> {
    prove_circuit_with_persistent_preprocessed_sources_with_channel::<
        Blake2sM31MerkleChannel,
        Blake2sPersistentMerkleCodec,
    >(base_column_pool, twiddles, preprocessed_source, persistent_pcs_tree, values, pcs_config)
}

/// Channel-generic form of [`prove_circuit_with_persistent_preprocessed_sources`].
/// The persistent PCS artifact's codec must name exactly the Merkle hasher of
/// the selected proof channel; no hash fallback is accepted.
pub fn prove_circuit_with_persistent_preprocessed_sources_with_channel<'cache, 'values, MC, C>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_source: &PersistentPreprocessedTraceSource<'cache>,
    persistent_pcs_tree: &PersistentPreprocessedPcsTreeFor<C>,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    crate::persistent_preprocessed_lde::static_preprocessed_source_log_size(
        preprocessed_source.cache.metadata(),
    )
    .and_then(|source_log_size| {
        crate::persistent_preprocessed_lde::validate_persistent_preprocessed_lde_capability(
            source_log_size,
            pcs_config,
        )
    })
    .map_err(|error| {
        CommitmentTreeStorageError::new(format!(
            "persistent preprocessed PCS domain is not representable: {error}"
        ))
    })?;
    if !persistent_pcs_tree.is_bound_to_cache(preprocessed_source.cache.metadata()) {
        return Err(CommitmentTreeStorageError::new(
            "persistent preprocessed PCS tree is not bound to the supplied preprocessing cache",
        )
        .into());
    }
    let paged_lde = persistent_pcs_tree.open_lde_value_reader().map_err(|error| {
        CommitmentTreeStorageError::new(format!(
            "failed to open the verified persistent preprocessed PCS tree: {error}"
        ))
    })?;
    let mut composition_pages = persistent_pcs_tree
        .open_composition_pages(
            preprocessed_source.cache.metadata(),
            preprocessed_source.preprocessed_column_ids(),
            preprocessed_source.preprocessed_column_ids(),
        )
        .map_err(|error| {
            CommitmentTreeStorageError::new(format!(
                "failed to open verified persistent preprocessed composition pages: {error}"
            ))
        })?;
    prove_circuit_with_verified_persistent_preprocessed_sources::<MC, C>(
        base_column_pool,
        twiddles,
        preprocessed_source,
        MaybeOwned::Owned(
            CommitmentTreeProver::<SimdBackend, MC>::from_external_storage(Box::new(
                persistent_pcs_tree.clone(),
            ))
            .map_err(|error| {
                CommitmentTreeStorageError::new(format!(
                    "failed to create the verified external preprocessed PCS view: {error}"
                ))
            })?,
        ),
        Box::new(paged_lde),
        &mut composition_pages,
        values,
        pcs_config,
    )
}

fn prove_circuit_with_verified_persistent_preprocessed_sources<'a, 'cache, 'values, MC, C>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_source: &PersistentPreprocessedTraceSource<'cache>,
    preprocessed_tree: MaybeOwned<'a, CommitmentTreeProver<SimdBackend, MC>>,
    paged_lde: Box<dyn PagedLdeColumns>,
    composition_pages: &mut dyn PreprocessedColumnPageProvider,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    prove_circuit_with_precompute_inner(
        base_column_pool,
        twiddles,
        &preprocessed_source.preprocessed_circuit,
        preprocessed_tree,
        Some(preprocessed_source.cache),
        Some(paged_lde),
        Some(preprocessed_source.preprocessed_column_ids()),
        Some(composition_pages),
        values,
        pcs_config,
    )
}

fn prove_circuit_with_precompute_inner<'a, 'cache, 'values, MC>(
    base_column_pool: &BaseColumnPool<SimdBackend>,
    twiddles: &TwiddleTree<SimdBackend>,
    preprocessed_circuit: &PreprocessedCircuit,
    preprocessed_tree: MaybeOwned<'a, CommitmentTreeProver<SimdBackend, MC>>,
    persistent_preprocessed: Option<&'cache PersistentPreprocessedCircuit>,
    preprocessed_paged_lde: Option<Box<dyn PagedLdeColumns>>,
    preprocessed_column_ids: Option<&[PreProcessedColumnId]>,
    persistent_composition_pages: Option<&mut dyn PreprocessedColumnPageProvider>,
    values: impl Into<ValuesView<'values>>,
    pcs_config: PcsConfig,
) -> Result<CircuitProof<MC::H>, ProvingError>
where
    MC: MerkleChannel,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    crate::persistent_preprocessed_lde::validate_dynamic_trace_lde_capability(
        preprocessed_circuit.trace_log_size(),
        pcs_config,
    )
    .map_err(|error| {
        CommitmentTreeStorageError::new(format!(
            "dynamic circuit PCS domain is not representable: {error}"
        ))
    })?;
    let values = values.into();
    let PreprocessedCircuit { preprocessed_trace, first_permutation_row, n_outputs, .. } =
        preprocessed_circuit;
    let trace_generator = TraceGenerator {
        qm31_ops_trace_generator: Qm31OpsTraceGenerator {
            first_permutation_row: *first_permutation_row,
        },
    };

    // Setup protocol.
    let channel = &mut MC::C::default();

    // Mix channel salt. Note that we first reduce it modulo `M31::P`, then cast it as QM31.
    let channel_salt = 0_u32;
    channel.mix_felts(&[channel_salt.into()]);
    pcs_config.fri_config.mix_into(channel);
    let mut commitment_scheme = CommitmentSchemeProver::<SimdBackend, MC>::with_memory_pool(
        pcs_config,
        twiddles,
        base_column_pool,
    );

    commitment_scheme.set_store_polynomials_coefficients();

    // Grab the preprocessed root for the circuit hash before it is consumed by `commit_tree` below.
    let preprocessed_root = preprocessed_tree.commitment_root();

    // Preprocessed trace.
    let preprocessed_commit_span =
        span!(Level::INFO, "Commit preprocessed trace", class = "PreprocessedCommit").entered();
    commitment_scheme.commit_tree(preprocessed_tree, channel);
    preprocessed_commit_span.exit();
    if let Some(source) = preprocessed_paged_lde {
        commitment_scheme.attach_preprocessed_paged_lde(source)?;
    }

    // Base trace.
    let mut tree_builder = commitment_scheme.tree_builder();
    let witness_trace_span =
        span!(Level::INFO, "Build witness trace", class = "WitnessTrace").entered();
    let (claim, component_log_sizes, interaction_generator) = match persistent_preprocessed {
        Some(cache) => write_trace_with_persistent_large_columns(
            values,
            preprocessed_trace.clone(),
            cache,
            *n_outputs,
            &mut tree_builder,
            &trace_generator,
            twiddles,
        )
        .map_err(|error| {
            CommitmentTreeStorageError::new(format!(
                "persistent preprocessed trace replay failed before witness commitment: {error}"
            ))
        })?,
        None => write_trace(
            values,
            preprocessed_trace.clone(),
            *n_outputs,
            &mut tree_builder,
            &trace_generator,
            twiddles,
        ),
    };
    witness_trace_span.exit();

    let circuit_hash = compute_circuit_hash::<MC::H>(
        &component_log_sizes,
        pcs_config.fri_config.log_blowup_factor,
        preprocessed_root,
    );
    MC::mix_hash(channel, circuit_hash);
    claim.mix_into(channel);
    let base_commit_span =
        span!(Level::INFO, "Commit witness trace", class = "BaseTraceCommit").entered();
    tree_builder.commit(channel);
    base_commit_span.exit();

    // Draw interaction elements.
    let interaction_pow_span =
        span!(Level::INFO, "Grind interaction nonce", class = "InteractionPOW").entered();
    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    interaction_pow_span.exit();
    channel.mix_u64(interaction_pow_nonce);
    let interaction_elements = CircuitInteractionElements::draw(channel);

    // Interaction trace.
    let mut tree_builder = commitment_scheme.tree_builder();
    let interaction_trace_span =
        span!(Level::INFO, "Build interaction trace", class = "InteractionTrace").entered();
    let interaction_claim = write_interaction_trace(
        &component_log_sizes,
        interaction_generator,
        &mut tree_builder,
        &interaction_elements,
        twiddles,
    )
    .map_err(|error| {
        CommitmentTreeStorageError::new(format!(
            "persistent preprocessed trace replay failed before interaction commitment: {error}"
        ))
    })?;
    interaction_trace_span.exit();

    // Validate lookup argument.
    assert_eq!(lookup_sum(&claim, &interaction_claim, &interaction_elements), QM31::zero());

    interaction_claim.mix_into(channel);
    let interaction_commit_span =
        span!(Level::INFO, "Commit interaction trace", class = "InteractionCommit").entered();
    tree_builder.commit(channel);
    interaction_commit_span.exit();
    // Component provers.
    let owned_preprocessed_column_ids;
    let component_preprocessed_column_ids = match preprocessed_column_ids {
        Some(ids) => ids,
        None => {
            owned_preprocessed_column_ids = preprocessed_trace.ids();
            &owned_preprocessed_column_ids
        }
    };
    let circuit_components = CircuitComponents::new(
        &interaction_elements,
        &interaction_claim,
        &component_log_sizes,
        component_preprocessed_column_ids,
    );
    let components = circuit_components.component_provers();

    // Prove stark.
    let stark_prove_span = span!(Level::INFO, "Prove STARK", class = "StarkProve").entered();
    let stark_proof = match persistent_composition_pages {
        Some(pages) => prove_ex_with_preprocessed_pages::<SimdBackend, _>(
            &components,
            channel,
            commitment_scheme,
            true,
            pages,
        )?,
        None => prove_ex::<SimdBackend, _>(&components, channel, commitment_scheme, true)?,
    };
    stark_prove_span.exit();
    Ok(CircuitProof {
        pcs_config,
        claim,
        interaction_pow_nonce,
        interaction_claim,
        stark_proof,
        channel_salt,
        circuit_hash,
    })
}

pub fn prepare_circuit_proof_for_circuit_verifier(
    circuit_proof: CircuitProof<Blake2sMerkleHasher>,
) -> (Proof<QM31>, CircuitPublicData<QM31>) {
    let CircuitProof {
        pcs_config,
        claim,
        interaction_pow_nonce,
        interaction_claim,
        stark_proof,
        channel_salt,
        circuit_hash: _,
    } = circuit_proof;

    // The claim's output values are the digest words the proven circuit wrote to its reserved
    // output wires, each already encoded as a `u32`.
    let output_words: [QM31; N_RESERVED] = claim
        .output_values
        .clone()
        .try_into()
        .expect("A circuit verified by the circuit verifier must output a Blake2s digest.");
    let public_data =
        CircuitPublicData { output_digest: HashValue(output_words.map(U32Wrapper::new_unsafe)) };

    let proof_config = ProofConfig::new(
        &all_circuit_components::<QM31>(),
        stark_proof.proof.sampled_values[PREPROCESSED_TRACE_IDX].len(),
        &pcs_config,
        INTERACTION_POW_BITS,
    );

    let proof = proof_from_stark_proof(
        &stark_proof,
        &proof_config,
        interaction_claim.claimed_sums.into_array().to_vec(),
        interaction_pow_nonce,
        channel_salt,
    );
    (proof, public_data)
}
