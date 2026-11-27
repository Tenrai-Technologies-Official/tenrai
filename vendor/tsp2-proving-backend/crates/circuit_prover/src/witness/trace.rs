use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use circuit_common::Qm31OpsTraceGenerator;
use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCacheMetadata,
    PersistentPreprocessedCircuit, PreProcessedTrace,
};
use circuit_verifier::circuit_claim::{
    CircuitClaim, CircuitInteractionClaim, CircuitInteractionElements,
};
use circuit_verifier::circuit_components::PerComponent;
use circuits::context::{U_VAR_IDX, ValuesView};
use itertools::Itertools;
use rayon::scope;
use stwo::core::channel::MerkleChannel;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::{CircleCoefficients, PolyOps};
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::{CommitmentTreeStorageError, TreeBuilder};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    TransactionInteractionStoreContext, TransactionInteractionStoreLayout,
    TransactionPrivateLogupStoreBudget, transaction_private_logup_page_values,
};

use crate::witness::components::{
    blake_g_gate, eq, m_31_to_u_32, qm31_ops, range_check_16, triple_xor, verify_bitwise_xor_4,
    verify_bitwise_xor_7, verify_bitwise_xor_8, verify_bitwise_xor_9, verify_bitwise_xor_12,
};
use crate::witness::paged_columns::TraceColumn;

pub struct TraceGenerator {
    pub qm31_ops_trace_generator: Qm31OpsTraceGenerator,
}

type ComponentPolynomials = Vec<CircleCoefficients<SimdBackend>>;

trait ComponentPolynomialSink {
    fn extend_component(&mut self, polynomials: ComponentPolynomials);
}

impl<MC: MerkleChannel> ComponentPolynomialSink for TreeBuilder<'_, '_, SimdBackend, MC>
where
    SimdBackend: BackendForChannel<MC>,
{
    fn extend_component(&mut self, polynomials: ComponentPolynomials) {
        self.extend_polys(polynomials);
    }
}

impl ComponentPolynomialSink for Vec<ComponentPolynomials> {
    fn extend_component(&mut self, polynomials: ComponentPolynomials) {
        self.push(polynomials);
    }
}

const PERSISTENT_LARGE_COLUMN_NAMES: [&str; 24] = [
    "eq_in0_address",
    "eq_in1_address",
    "qm31_ops_in0_address",
    "qm31_ops_in1_address",
    "qm31_ops_out_address",
    "qm31_ops_mults",
    "qm31_ops_add_flag",
    "qm31_ops_sub_flag",
    "qm31_ops_mul_flag",
    "qm31_ops_pointwise_mul_flag",
    "m31_to_u32_input_addr",
    "m31_to_u32_output_addr",
    "m31_to_u32_multiplicity",
    "blake_g_gate_input_addr_a",
    "blake_g_gate_input_addr_b",
    "blake_g_gate_input_addr_c",
    "blake_g_gate_input_addr_d",
    "blake_g_gate_input_addr_f0",
    "blake_g_gate_input_addr_f1",
    "blake_g_gate_output_addr_a",
    "blake_g_gate_output_addr_b",
    "blake_g_gate_output_addr_c",
    "blake_g_gate_output_addr_d",
    "blake_g_gate_multiplicity",
];

const PAGED_PRIVATE_COLUMN_NAMES: [&str; 18] = [
    "eq_in0_address",
    "eq_in1_address",
    "qm31_ops_in0_address",
    "qm31_ops_in1_address",
    "qm31_ops_out_address",
    "qm31_ops_mults",
    "qm31_ops_add_flag",
    "qm31_ops_sub_flag",
    "qm31_ops_mul_flag",
    "qm31_ops_pointwise_mul_flag",
    "triple_xor_input_addr_0",
    "triple_xor_input_addr_1",
    "triple_xor_input_addr_2",
    "triple_xor_output_addr",
    "triple_xor_multiplicity",
    "m31_to_u32_input_addr",
    "m31_to_u32_output_addr",
    "m31_to_u32_multiplicity",
];

/// Returns the complete static columns replayed through the verified bounded
/// Eq/QM31 readers.  Their manifest order still belongs to the static AIR
/// layout; this list only controls which raw columns a warm trace may omit.
pub(crate) fn persistent_large_column_ids() -> [PreProcessedColumnId; 24] {
    PERSISTENT_LARGE_COLUMN_NAMES.map(|id| PreProcessedColumnId { id: id.to_owned() })
}

/// Large assignment trace components can either retain their ordinary
/// in-memory lookup input or replay it from an already verified static cache
/// after the lookup challenges have been drawn.
///
/// Keeping this distinction at the trace boundary is important: a persistent
/// source error must reject the whole proof before its interaction columns are
/// committed, rather than silently falling back to stale in-memory columns.
enum EqLookupSource<'a, 'cache> {
    InMemory(eq::LookupData),
    Persistent(eq::PersistentLookupGenerator<'a, 'cache>),
    Paged(eq::PagedLookupGenerator<'cache>),
}

enum Qm31OpsLookupSource<'a, 'cache> {
    InMemory(qm31_ops::LookupGenerator<'a>),
    Persistent(qm31_ops::PersistentLookupGenerator<'a, 'cache>),
    Paged(qm31_ops::PagedLookupGenerator<'cache>),
}

enum BlakeGGateLookupSource<'a, 'cache> {
    InMemory(blake_g_gate::InteractionClaimGenerator),
    Persistent(blake_g_gate::PersistentInteractionClaimGenerator<'a, 'cache>),
}

enum M31ToU32LookupSource<'a, 'cache> {
    InMemory(m_31_to_u_32::InteractionClaimGenerator),
    Persistent(m_31_to_u_32::PersistentInteractionClaimGenerator<'a, 'cache>),
    Paged(m_31_to_u_32::PagedLookupGenerator<'cache>),
}

enum TripleXorLookupSource<'cache> {
    InMemory(triple_xor::InteractionClaimGenerator),
    Paged(triple_xor::PagedLookupGenerator<'cache>),
}

struct PagedM31BaseRequest<'cache> {
    cache: &'cache PersistentPreprocessedCircuit,
    destination: PathBuf,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
}

struct PagedTripleXorBaseRequest<'cache> {
    cache: &'cache PersistentPreprocessedCircuit,
    destination: PathBuf,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
}

struct LargeComponentTrace<'a, 'cache> {
    eq_polys: ComponentPolynomials,
    eq_log_size: u32,
    eq_lookup_data: EqLookupSource<'a, 'cache>,
    qm31_ops_polys: ComponentPolynomials,
    qm31_ops_log_size: u32,
    qm31_ops_lookup_data: Qm31OpsLookupSource<'a, 'cache>,
}

fn write_in_memory_large_components<'a>(
    context_values: ValuesView<'a>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    trace_generator: &TraceGenerator,
    twiddles: &TwiddleTree<SimdBackend>,
) -> LargeComponentTrace<'a, 'static> {
    let eq_trace = Arc::clone(&preprocessed_trace);
    let qm31_ops_trace = Arc::clone(&preprocessed_trace);
    let (
        (eq_trace, eq_log_size, eq_lookup_data),
        (qm31_ops_trace, qm31_ops_log_size, qm31_ops_lookup_data),
    ) = rayon::join(
        || {
            let (trace, log_size, lookup_data) = eq::write_trace(context_values, eq_trace.as_ref());
            (
                SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                log_size,
                EqLookupSource::InMemory(lookup_data),
            )
        },
        || {
            let (trace, log_size, lookup_data) = qm31_ops::write_trace(
                context_values,
                qm31_ops_trace,
                &trace_generator.qm31_ops_trace_generator,
            );
            (
                SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                log_size,
                Qm31OpsLookupSource::InMemory(lookup_data),
            )
        },
    );
    LargeComponentTrace {
        eq_polys: eq_trace,
        eq_log_size,
        eq_lookup_data,
        qm31_ops_polys: qm31_ops_trace,
        qm31_ops_log_size,
        qm31_ops_lookup_data,
    }
}

fn write_persistent_large_components<'a, 'cache>(
    context_values: ValuesView<'a>,
    cache: &'cache PersistentPreprocessedCircuit,
    trace_generator: &TraceGenerator,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<LargeComponentTrace<'a, 'cache>, PersistentPreprocessedCacheError> {
    let (eq_result, qm31_ops_result): (
        Result<
            (ComponentPolynomials, u32, EqLookupSource<'a, 'cache>),
            PersistentPreprocessedCacheError,
        >,
        Result<
            (ComponentPolynomials, u32, Qm31OpsLookupSource<'a, 'cache>),
            PersistentPreprocessedCacheError,
        >,
    ) = rayon::join(
        || {
            let (trace, log_size, lookup_data) =
                eq::write_trace_from_persistent_eq_addresses(context_values, cache)?;
            Ok((
                SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                log_size,
                EqLookupSource::Persistent(lookup_data),
            ))
        },
        || {
            let (trace, log_size, lookup_data) =
                qm31_ops::write_trace_from_persistent_qm31_addresses(
                    context_values,
                    cache,
                    &trace_generator.qm31_ops_trace_generator,
                )?;
            Ok((
                SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                log_size,
                Qm31OpsLookupSource::Persistent(lookup_data),
            ))
        },
    );
    let (eq_polys, eq_log_size, eq_lookup_data) = eq_result?;
    let (qm31_ops_polys, qm31_ops_log_size, qm31_ops_lookup_data) = qm31_ops_result?;
    Ok(LargeComponentTrace {
        eq_polys,
        eq_log_size,
        eq_lookup_data,
        qm31_ops_polys,
        qm31_ops_log_size,
        qm31_ops_lookup_data,
    })
}

pub fn write_trace<'a, MC: MerkleChannel>(
    context_values: ValuesView<'a>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    n_outputs: usize,
    tree_builder: &mut TreeBuilder<'_, '_, SimdBackend, MC>,
    trace_generator: &TraceGenerator,
    twiddles: &TwiddleTree<SimdBackend>,
) -> (CircuitClaim, PerComponent<u32>, CircuitInteractionClaimGenerator<'a, 'static>)
where
    SimdBackend: BackendForChannel<MC>,
{
    let large_components = write_in_memory_large_components(
        context_values,
        Arc::clone(&preprocessed_trace),
        trace_generator,
        twiddles,
    );
    write_trace_after_large_components(
        context_values,
        preprocessed_trace,
        n_outputs,
        tree_builder,
        twiddles,
        large_components,
        None,
        None,
        None,
    )
    .expect("the in-memory trace source cannot fail static cache verification")
}

#[derive(Clone, Copy, Debug)]
pub struct PagedTracePreparationBudget {
    pub maximum_base_store_bytes: u64,
    pub maximum_retained_preprocessed_bytes: usize,
    pub maximum_native_polynomial_bytes: usize,
}

/// Owns only a directory created by this proof attempt. Existing paths are
/// never adopted, overwritten or removed.
pub(crate) struct PrivateTraceAttemptDirectory {
    path: PathBuf,
}

impl PrivateTraceAttemptDirectory {
    pub(crate) fn create(path: impl AsRef<Path>) -> Result<Self, CommitmentTreeStorageError> {
        let requested = path.as_ref();
        let name = requested
            .file_name()
            .ok_or_else(|| paged_trace_error("private attempt directory has no final name"))?;
        let parent = requested
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(paged_trace_error)?;
        let path = std::fs::canonicalize(parent).map_err(paged_trace_error)?.join(name);
        std::fs::create_dir(&path).map_err(paged_trace_error)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTraceAttemptDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The witness view has been consumed. Only transaction-private base stores,
/// bounded native polynomials and owned lookup generators remain.
pub struct PreparedPagedBaseTrace<'cache> {
    pub(crate) claim: CircuitClaim,
    pub(crate) component_log_sizes: PerComponent<u32>,
    pub(crate) columns: Vec<TraceColumn>,
    pub(crate) interaction_generator: PagedCircuitInteractionClaimGenerator<'cache>,
    pub(crate) cache_metadata: PersistentPreprocessedCacheMetadata,
    pub(crate) nonsecret_context: TransactionInteractionStoreContext,
    // Keep this last so owned stores and lookup generators close first.
    pub(crate) directory_guard: PrivateTraceAttemptDirectory,
}

impl PreparedPagedBaseTrace<'_> {
    pub fn claim(&self) -> &CircuitClaim {
        &self.claim
    }
    pub fn component_log_sizes(&self) -> &PerComponent<u32> {
        &self.component_log_sizes
    }
    pub fn cache_metadata(&self) -> &PersistentPreprocessedCacheMetadata {
        &self.cache_metadata
    }
}

fn paged_trace_error(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(error.to_string())
}

fn large_trace_shape(
    cache: &PersistentPreprocessedCircuit,
    id: &str,
) -> Result<(usize, u32), CommitmentTreeStorageError> {
    let rows = cache
        .metadata()
        .columns
        .iter()
        .find(|column| column.id.id == id)
        .ok_or_else(|| paged_trace_error("required trace column is absent from preprocessing"))?
        .len;
    if rows < 16 || !rows.is_power_of_two() || rows.ilog2() > 30 {
        return Err(paged_trace_error("trace column has an invalid SIMD row count"));
    }
    Ok((rows, rows.ilog2()))
}

fn native_trace_shape(
    cache: &PersistentPreprocessedCircuit,
) -> Result<PerComponent<(usize, u32)>, CommitmentTreeStorageError> {
    let fixed = |log_size| (1usize << log_size, log_size);
    Ok(PerComponent {
        eq: large_trace_shape(cache, "eq_in0_address")?,
        qm31_ops: large_trace_shape(cache, "qm31_ops_in0_address")?,
        triple_xor: large_trace_shape(cache, "triple_xor_input_addr_0")?,
        m_31_to_u_32: large_trace_shape(cache, "m31_to_u32_input_addr")?,
        blake_g_gate: large_trace_shape(cache, "blake_g_gate_input_addr_a")?,
        verify_bitwise_xor_8: fixed(crate::circuit_air::components::verify_bitwise_xor_8::LOG_SIZE),
        verify_bitwise_xor_12: fixed(
            crate::circuit_air::components::verify_bitwise_xor_12::LOG_SIZE,
        ),
        verify_bitwise_xor_4: fixed(crate::circuit_air::components::verify_bitwise_xor_4::LOG_SIZE),
        verify_bitwise_xor_7: fixed(crate::circuit_air::components::verify_bitwise_xor_7::LOG_SIZE),
        verify_bitwise_xor_9: fixed(crate::circuit_air::components::verify_bitwise_xor_9::LOG_SIZE),
        range_check_16: fixed(crate::circuit_air::components::range_check_16::LOG_SIZE),
    })
}

fn native_trace_column_counts() -> PerComponent<usize> {
    use crate::circuit_air::components as air;
    PerComponent {
        eq: air::eq::N_TRACE_COLUMNS,
        qm31_ops: air::qm_31_ops::N_TRACE_COLUMNS,
        triple_xor: air::triple_xor::N_TRACE_COLUMNS,
        m_31_to_u_32: air::m_31_to_u_32::N_TRACE_COLUMNS,
        blake_g_gate: air::blake_g_gate::N_TRACE_COLUMNS,
        verify_bitwise_xor_8: air::verify_bitwise_xor_8::N_TRACE_COLUMNS,
        verify_bitwise_xor_12: air::verify_bitwise_xor_12::N_TRACE_COLUMNS,
        verify_bitwise_xor_4: air::verify_bitwise_xor_4::N_TRACE_COLUMNS,
        verify_bitwise_xor_7: air::verify_bitwise_xor_7::N_TRACE_COLUMNS,
        verify_bitwise_xor_9: air::verify_bitwise_xor_9::N_TRACE_COLUMNS,
        range_check_16: air::range_check_16::N_TRACE_COLUMNS,
    }
}

/// The caller owns the private attempt directory and removes it on every
/// failed proof. Public preprocessing never receives these stores.
pub fn prepare_paged_base_trace<'cache>(
    context_values: ValuesView<'_>,
    cache: &'cache PersistentPreprocessedCircuit,
    trace_generator: &TraceGenerator,
    twiddles: &TwiddleTree<SimdBackend>,
    private_destination: impl AsRef<Path>,
    nonsecret_context: TransactionInteractionStoreContext,
    budget: PagedTracePreparationBudget,
) -> Result<PreparedPagedBaseTrace<'cache>, CommitmentTreeStorageError> {
    let metadata = cache.metadata();
    if context_values.len() != metadata.n_vars
        || trace_generator.qm31_ops_trace_generator.first_permutation_row
            != metadata.first_permutation_row
        || U_VAR_IDX
            .checked_add(1)
            .and_then(|start| start.checked_add(metadata.n_outputs))
            .is_none_or(|end| end > context_values.len())
    {
        return Err(paged_trace_error("paged assignment does not match the preprocessing shape"));
    }
    let shape = native_trace_shape(cache)?;
    let counts = native_trace_column_counts();
    let omitted = PAGED_PRIVATE_COLUMN_NAMES
        .iter()
        .map(|id| PreProcessedColumnId { id: (*id).to_owned() })
        .collect::<Vec<_>>();
    let retained_bytes = metadata
        .columns
        .iter()
        .filter(|column| !omitted.contains(&column.id))
        .try_fold(0usize, |bytes, column| {
            column.len.checked_mul(4).and_then(|n| bytes.checked_add(n))
        })
        .ok_or_else(|| paged_trace_error("retained static trace size overflows"))?;
    if retained_bytes > budget.maximum_retained_preprocessed_bytes {
        return Err(paged_trace_error("retained static trace exceeds its explicit RAM budget"));
    }
    let native_bytes = shape
        .into_array()
        .into_iter()
        .zip(counts.into_array())
        .enumerate()
        .filter(|(component, _)| !matches!(component, 0 | 1 | 2 | 3))
        .try_fold(0usize, |bytes, (_, ((rows, log_size), columns))| {
            let domain = stwo::core::poly::circle::CanonicCoset::new(log_size).circle_domain();
            if !domain.half_coset.is_doubling_of(twiddles.root_coset) {
                return None;
            }
            rows.checked_mul(columns)?.checked_mul(4)?.checked_add(bytes)
        })
        .ok_or_else(|| paged_trace_error("native trace size or twiddle coverage is invalid"))?;
    if native_bytes > budget.maximum_native_polynomial_bytes {
        return Err(paged_trace_error("native trace polynomials exceed their explicit RAM budget"));
    }
    let eq_pages = transaction_private_logup_page_values(shape.eq.1).map_err(paged_trace_error)?;
    let qm31_pages =
        transaction_private_logup_page_values(shape.qm31_ops.1).map_err(paged_trace_error)?;
    let eq_bytes = TransactionInteractionStoreLayout {
        row_count: shape.eq.0,
        column_count: counts.eq / 4,
        page_values: eq_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let qm31_bytes = TransactionInteractionStoreLayout {
        row_count: shape.qm31_ops.0,
        column_count: counts.qm31_ops / 4,
        page_values: qm31_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let triple_xor_pages =
        transaction_private_logup_page_values(shape.triple_xor.1).map_err(paged_trace_error)?;
    let triple_xor_bytes = TransactionInteractionStoreLayout {
        row_count: shape.triple_xor.0,
        column_count: counts.triple_xor / 4,
        page_values: triple_xor_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let m31_pages =
        transaction_private_logup_page_values(shape.m_31_to_u_32.1).map_err(paged_trace_error)?;
    let m31_bytes = TransactionInteractionStoreLayout {
        row_count: shape.m_31_to_u_32.0,
        column_count: 1,
        page_values: m31_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    if eq_bytes
        .checked_add(qm31_bytes)
        .and_then(|bytes| bytes.checked_add(triple_xor_bytes))
        .and_then(|bytes| bytes.checked_add(m31_bytes))
        .is_none_or(|bytes| bytes > budget.maximum_base_store_bytes)
    {
        return Err(paged_trace_error("private base traces exceed their explicit SSD budget"));
    }

    let directory_guard = PrivateTraceAttemptDirectory::create(private_destination)?;
    let retained_trace = cache.load_in_memory_except(&omitted).map_err(paged_trace_error)?;
    let (eq_store, eq_log_size) = eq::write_trace_pages_from_persistent_eq_addresses(
        context_values,
        cache,
        directory_guard.path().join("eq-base"),
        nonsecret_context,
        eq_pages,
    )
    .map_err(paged_trace_error)?;
    let (qm31_store, qm31_ops_log_size) =
        qm31_ops::write_trace_pages_from_persistent_qm31_addresses(
            context_values,
            cache,
            &trace_generator.qm31_ops_trace_generator,
            directory_guard.path().join("qm31-base"),
            nonsecret_context,
            qm31_pages,
        )
        .map_err(paged_trace_error)?;
    let eq_store = Arc::new(eq_store);
    let qm31_store = Arc::new(qm31_store);
    let context_digest = eq_store.metadata().context_digest;
    let mut columns = TraceColumn::secure_coordinates(Arc::clone(&eq_store), &context_digest)?;
    if columns.len() != counts.eq {
        return Err(paged_trace_error("paged Eq trace has the wrong coordinate count"));
    }
    let qm31_columns = TraceColumn::secure_coordinates(Arc::clone(&qm31_store), &context_digest)?;
    if qm31_columns.len() != counts.qm31_ops {
        return Err(paged_trace_error("paged QM31 trace has the wrong coordinate count"));
    }
    columns.extend(qm31_columns);
    let large_components = LargeComponentTrace {
        eq_polys: vec![],
        eq_log_size,
        eq_lookup_data: EqLookupSource::Paged(
            eq::PagedLookupGenerator::new(cache, eq_store, eq_log_size, nonsecret_context)
                .map_err(paged_trace_error)?,
        ),
        qm31_ops_polys: vec![],
        qm31_ops_log_size,
        qm31_ops_lookup_data: Qm31OpsLookupSource::Paged(
            qm31_ops::PagedLookupGenerator::new(
                cache,
                qm31_store,
                qm31_ops_log_size,
                nonsecret_context,
            )
            .map_err(paged_trace_error)?,
        ),
    };
    let mut component_polynomials =
        Vec::with_capacity(circuit_verifier::circuit_components::N_COMPONENTS);
    let (claim, component_log_sizes, generators) = write_trace_after_large_components(
        context_values,
        retained_trace,
        metadata.n_outputs,
        &mut component_polynomials,
        twiddles,
        large_components,
        None,
        Some(PagedM31BaseRequest {
            cache,
            destination: directory_guard.path().join("m31-base"),
            nonsecret_context,
            page_values: m31_pages,
        }),
        Some(PagedTripleXorBaseRequest {
            cache,
            destination: directory_guard.path().join("triple-xor-base"),
            nonsecret_context,
            page_values: triple_xor_pages,
        }),
    )
    .map_err(paged_trace_error)?;
    if component_polynomials.len() != circuit_verifier::circuit_components::N_COMPONENTS {
        return Err(paged_trace_error("native trace component order is incomplete"));
    }
    let mut m31_columns = Some(match &generators.m_31_to_u_32 {
        M31ToU32LookupSource::Paged(generator) => {
            TraceColumn::secure_coordinates(generator.base_store(), &context_digest)?
        }
        _ => return Err(paged_trace_error("paged base trace retained a resident M31 generator")),
    });
    let mut triple_xor_columns = Some(match &generators.triple_xor {
        TripleXorLookupSource::Paged(generator) => {
            TraceColumn::secure_coordinates(generator.base_store(), &context_digest)?
        }
        _ => {
            return Err(paged_trace_error(
                "paged base trace retained a resident Triple-XOR generator",
            ));
        }
    });
    for (index, (polynomials, expected_columns)) in
        component_polynomials.into_iter().zip(counts.into_array()).enumerate()
    {
        if index < 2 || index == 2 || index == 3 {
            if !polynomials.is_empty() {
                return Err(paged_trace_error(
                    "large paged traces unexpectedly retained polynomials",
                ));
            }
            if index == 2 {
                let triple_xor_columns =
                    triple_xor_columns.take().expect("one Triple-XOR component");
                if triple_xor_columns.len() != expected_columns {
                    return Err(paged_trace_error(
                        "paged Triple-XOR base has the wrong coordinate count",
                    ));
                }
                columns.extend(triple_xor_columns);
            }
            if index == 3 {
                let m31_columns = m31_columns.take().expect("one M31 component");
                if m31_columns.len() != expected_columns {
                    return Err(paged_trace_error("paged M31 base has the wrong coordinate count"));
                }
                columns.extend(m31_columns);
            }
        } else {
            if polynomials.len() != expected_columns {
                return Err(paged_trace_error(
                    "native trace coordinate count differs from the AIR",
                ));
            }
            columns.extend(polynomials.into_iter().map(TraceColumn::Polynomial));
        }
    }
    let [base_logs, _] =
        circuit_verifier::circuit_claim::column_log_sizes_per_tree(&component_log_sizes);
    if columns.iter().map(TraceColumn::log_size).ne(base_logs) {
        return Err(paged_trace_error("paged base columns differ from the canonical AIR layout"));
    }
    Ok(PreparedPagedBaseTrace {
        claim,
        component_log_sizes,
        columns,
        interaction_generator: generators.into_paged(context_digest, component_log_sizes)?,
        cache_metadata: metadata.clone(),
        nonsecret_context,
        directory_guard,
    })
}

/// Builds the witness trace while replaying qualified large static columns
/// from an immutable verified preprocessed cache. Components without a
/// qualified source adapter retain the in-memory path.
///
/// This function deliberately returns the cache error to its caller. A late
/// payload or digest mismatch therefore prevents both the base and interaction
/// trace from entering the commitment path.
pub(crate) fn write_trace_with_persistent_large_columns<'a, 'cache, MC: MerkleChannel>(
    context_values: ValuesView<'a>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    persistent_preprocessed: &'cache PersistentPreprocessedCircuit,
    n_outputs: usize,
    tree_builder: &mut TreeBuilder<'_, '_, SimdBackend, MC>,
    trace_generator: &TraceGenerator,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<
    (CircuitClaim, PerComponent<u32>, CircuitInteractionClaimGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
>
where
    SimdBackend: BackendForChannel<MC>,
{
    let large_components = write_persistent_large_components(
        context_values,
        persistent_preprocessed,
        trace_generator,
        twiddles,
    )?;
    write_trace_after_large_components(
        context_values,
        preprocessed_trace,
        n_outputs,
        tree_builder,
        twiddles,
        large_components,
        Some(persistent_preprocessed),
        None,
        None,
    )
}

fn write_trace_after_large_components<'a, 'cache, S: ComponentPolynomialSink>(
    context_values: ValuesView<'a>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    n_outputs: usize,
    polynomial_sink: &mut S,
    twiddles: &TwiddleTree<SimdBackend>,
    large_components: LargeComponentTrace<'a, 'cache>,
    persistent_preprocessed: Option<&'cache PersistentPreprocessedCircuit>,
    paged_m31: Option<PagedM31BaseRequest<'cache>>,
    paged_triple_xor: Option<PagedTripleXorBaseRequest<'cache>>,
) -> Result<
    (CircuitClaim, PerComponent<u32>, CircuitInteractionClaimGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
> {
    let preprocessed_trace_ref = preprocessed_trace.as_ref();
    let LargeComponentTrace {
        eq_polys,
        eq_log_size,
        eq_lookup_data,
        qm31_ops_polys,
        qm31_ops_log_size,
        qm31_ops_lookup_data,
    } = large_components;

    let mut verify_bitwise_xor_8_state = MaybeUninit::uninit();
    let mut verify_bitwise_xor_12_state = MaybeUninit::uninit();
    let mut verify_bitwise_xor_4_state = MaybeUninit::uninit();
    let mut verify_bitwise_xor_7_state = MaybeUninit::uninit();
    let mut verify_bitwise_xor_9_state = MaybeUninit::uninit();
    let mut range_check_16_state = MaybeUninit::uninit();
    let mut verify_bitwise_xor_8_result = MaybeUninit::uninit();
    let mut verify_bitwise_xor_12_result = MaybeUninit::uninit();
    let mut verify_bitwise_xor_4_result = MaybeUninit::uninit();
    let mut verify_bitwise_xor_7_result = MaybeUninit::uninit();
    let mut verify_bitwise_xor_9_result = MaybeUninit::uninit();
    let mut range_check_16_result = MaybeUninit::uninit();
    let mut triple_xor_result = MaybeUninit::uninit();
    let mut blake_g_gate_result = MaybeUninit::uninit();
    let mut blake_g_gate_polys_result = MaybeUninit::uninit();
    let mut m_31_to_u_32_polys_result = MaybeUninit::uninit();
    scope(|s| {
        // Initialize claim generators in a subscope.
        scope(|s| {
            s.spawn(|_| {
                verify_bitwise_xor_8_state
                    .write(verify_bitwise_xor_8::ClaimGenerator::new(preprocessed_trace.clone()));
            });
            s.spawn(|_| {
                verify_bitwise_xor_12_state
                    .write(verify_bitwise_xor_12::ClaimGenerator::new(preprocessed_trace.clone()));
            });
            s.spawn(|_| {
                verify_bitwise_xor_4_state
                    .write(verify_bitwise_xor_4::ClaimGenerator::new(preprocessed_trace.clone()));
            });
            s.spawn(|_| {
                verify_bitwise_xor_7_state
                    .write(verify_bitwise_xor_7::ClaimGenerator::new(preprocessed_trace.clone()));
            });
            s.spawn(|_| {
                verify_bitwise_xor_9_state
                    .write(verify_bitwise_xor_9::ClaimGenerator::new(preprocessed_trace.clone()));
            });
            s.spawn(|_| {
                range_check_16_state
                    .write(range_check_16::ClaimGenerator::new(preprocessed_trace.clone()));
            });
        });

        // SAFETY: Claim generators were initialized by the subscope above.
        // Move xor/range-check states out of MaybeUninit into owned locals so we can
        // borrow them for blake_gate/blake_g/triple_xor_32, then move them into spawns.
        let verify_bitwise_xor_8_state = unsafe { verify_bitwise_xor_8_state.assume_init() };
        let verify_bitwise_xor_12_state = unsafe { verify_bitwise_xor_12_state.assume_init() };
        let verify_bitwise_xor_4_state = unsafe { verify_bitwise_xor_4_state.assume_init() };
        let verify_bitwise_xor_7_state = unsafe { verify_bitwise_xor_7_state.assume_init() };
        let verify_bitwise_xor_9_state = unsafe { verify_bitwise_xor_9_state.assume_init() };
        let range_check_16_state = unsafe { range_check_16_state.assume_init() };

        // triple_xor gate, m31_to_u32, and blake_g_gate mutate
        // xor/range-check states through shared refs, so they must complete before those
        // states are consumed.
        scope(|s| {
            s.spawn(|_| {
                let result: Result<_, PersistentPreprocessedCacheError> = if let Some(request) =
                    paged_triple_xor
                {
                    (|| {
                        let (store, claim) = triple_xor::write_trace_pages_from_persistent_columns(
                            context_values,
                            request.cache,
                            &verify_bitwise_xor_8_state,
                            request.destination,
                            request.nonsecret_context,
                            request.page_values,
                        )
                        .map_err(|error| {
                            PersistentPreprocessedCacheError::Io(std::io::Error::other(
                                error.to_string(),
                            ))
                        })?;
                        let generator = triple_xor::PagedLookupGenerator::new(
                            request.cache,
                            Arc::new(store),
                            claim.log_size,
                            request.nonsecret_context,
                        )
                        .map_err(|error| {
                            PersistentPreprocessedCacheError::Io(std::io::Error::other(
                                error.to_string(),
                            ))
                        })?;
                        Ok((vec![], (claim, TripleXorLookupSource::Paged(generator))))
                    })()
                } else {
                    let (trace, claim, generator) = triple_xor::write_trace(
                        context_values,
                        preprocessed_trace_ref,
                        &verify_bitwise_xor_8_state,
                    );
                    Ok((
                        SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                        (claim, TripleXorLookupSource::InMemory(generator)),
                    ))
                };
                triple_xor_result.write(result);
            });
            s.spawn(|_| {
                if let Some(request) = paged_m31 {
                    let result = (|| {
                        let (store, claim) =
                            m_31_to_u_32::write_trace_pages_from_persistent_columns(
                                context_values,
                                request.cache,
                                &range_check_16_state,
                                request.destination,
                                request.nonsecret_context,
                                request.page_values,
                            )
                            .map_err(|error| {
                                PersistentPreprocessedCacheError::Io(std::io::Error::other(
                                    error.to_string(),
                                ))
                            })?;
                        let generator = m_31_to_u_32::PagedLookupGenerator::new(
                            request.cache,
                            Arc::new(store),
                            claim.log_size,
                            request.nonsecret_context,
                        )
                        .map_err(|error| {
                            PersistentPreprocessedCacheError::Io(std::io::Error::other(
                                error.to_string(),
                            ))
                        })?;
                        Ok((vec![], (claim, M31ToU32LookupSource::Paged(generator))))
                    })();
                    m_31_to_u_32_polys_result.write(result);
                    return;
                }
                let result = match persistent_preprocessed {
                    Some(cache) => m_31_to_u_32::write_trace_from_persistent_columns(
                        context_values,
                        cache,
                        &range_check_16_state,
                    )
                    .map(|(trace, claim, generator)| {
                        (trace, claim, M31ToU32LookupSource::Persistent(generator))
                    }),
                    None => {
                        let (trace, claim, generator) = m_31_to_u_32::write_trace(
                            context_values,
                            preprocessed_trace_ref,
                            &range_check_16_state,
                        );
                        Ok((trace, claim, M31ToU32LookupSource::InMemory(generator)))
                    }
                };
                m_31_to_u_32_polys_result.write(result.map(|(trace, claim, generator)| {
                    (
                        SimdBackend::interpolate_columns(trace.to_evals(), twiddles),
                        (claim, generator),
                    )
                }));
            });
            s.spawn(|_| {
                let result = match persistent_preprocessed {
                    Some(cache) => blake_g_gate::write_trace_from_persistent_columns(
                        context_values,
                        cache,
                        &verify_bitwise_xor_8_state,
                        &verify_bitwise_xor_12_state,
                        &verify_bitwise_xor_4_state,
                        &verify_bitwise_xor_9_state,
                        &verify_bitwise_xor_7_state,
                    )
                    .map(|(trace, claim, generator)| {
                        (trace, claim, BlakeGGateLookupSource::Persistent(generator))
                    }),
                    None => {
                        let (trace, claim, generator) = blake_g_gate::write_trace(
                            context_values,
                            preprocessed_trace_ref,
                            &verify_bitwise_xor_8_state,
                            &verify_bitwise_xor_12_state,
                            &verify_bitwise_xor_4_state,
                            &verify_bitwise_xor_9_state,
                            &verify_bitwise_xor_7_state,
                        );
                        Ok((trace, claim, BlakeGGateLookupSource::InMemory(generator)))
                    }
                };
                blake_g_gate_result.write(result);
            });
        });

        // SAFETY: The subscope above guarantees triple_xor, m_31_to_u_32, and blake_g_gate have
        // finished mutating xor/range-check states. Interpolations and xor/range-check
        // write_trace calls can now run in parallel.
        s.spawn(|_| {
            let result = unsafe { blake_g_gate_result.assume_init() }.map(|(trace, claim, icg)| {
                (SimdBackend::interpolate_columns(trace.to_evals(), twiddles), (claim, icg))
            });
            blake_g_gate_polys_result.write(result);
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = verify_bitwise_xor_8_state.write_trace();
            let polys = SimdBackend::interpolate_columns(trace.to_evals(), twiddles);
            verify_bitwise_xor_8_result.write((polys, interaction_claim_gen));
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = verify_bitwise_xor_12_state.write_trace();
            // verify_bitwise_xor_12 returns Vec<CircleEvaluation> directly, not ComponentTrace.
            let polys = SimdBackend::interpolate_columns(trace, twiddles);
            verify_bitwise_xor_12_result.write((polys, interaction_claim_gen));
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = verify_bitwise_xor_4_state.write_trace();
            let polys = SimdBackend::interpolate_columns(trace.to_evals(), twiddles);
            verify_bitwise_xor_4_result.write((polys, interaction_claim_gen));
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = verify_bitwise_xor_7_state.write_trace();
            let polys = SimdBackend::interpolate_columns(trace.to_evals(), twiddles);
            verify_bitwise_xor_7_result.write((polys, interaction_claim_gen));
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = verify_bitwise_xor_9_state.write_trace();
            let polys = SimdBackend::interpolate_columns(trace.to_evals(), twiddles);
            verify_bitwise_xor_9_result.write((polys, interaction_claim_gen));
        });
        s.spawn(|_| {
            let (trace, _claim, interaction_claim_gen) = range_check_16_state.write_trace();
            let polys = SimdBackend::interpolate_columns(trace.to_evals(), twiddles);
            range_check_16_result.write((polys, interaction_claim_gen));
        });
    });

    // SAFETY: All MaybeUninit values were initialized by the scope above.
    let (
        (triple_xor_polys, (triple_xor_claim, triple_xor_interaction_claim_gen)),
        (m_31_to_u_32_polys, (m_31_to_u_32_claim, m_31_to_u_32_interaction_claim_gen)),
        (blake_g_gate_polys, (blake_g_gate_claim, blake_g_gate_interaction_claim_gen)),
        (verify_bitwise_xor_8_polys, verify_bitwise_xor_8_interaction_claim_gen),
        (verify_bitwise_xor_12_polys, verify_bitwise_xor_12_interaction_claim_gen),
        (verify_bitwise_xor_4_polys, verify_bitwise_xor_4_interaction_claim_gen),
        (verify_bitwise_xor_7_polys, verify_bitwise_xor_7_interaction_claim_gen),
        (verify_bitwise_xor_9_polys, verify_bitwise_xor_9_interaction_claim_gen),
        (range_check_16_polys, range_check_16_interaction_claim_gen),
    ) = unsafe {
        (
            triple_xor_result.assume_init()?,
            m_31_to_u_32_polys_result.assume_init()?,
            blake_g_gate_polys_result.assume_init()?,
            verify_bitwise_xor_8_result.assume_init(),
            verify_bitwise_xor_12_result.assume_init(),
            verify_bitwise_xor_4_result.assume_init(),
            verify_bitwise_xor_7_result.assume_init(),
            verify_bitwise_xor_9_result.assume_init(),
            range_check_16_result.assume_init(),
        )
    };

    let log_sizes = PerComponent {
        eq: eq_log_size,
        qm31_ops: qm31_ops_log_size,
        triple_xor: triple_xor_claim.log_size,
        m_31_to_u_32: m_31_to_u_32_claim.log_size,
        blake_g_gate: blake_g_gate_claim.log_size,
        verify_bitwise_xor_8: crate::circuit_air::components::verify_bitwise_xor_8::LOG_SIZE,
        verify_bitwise_xor_12: crate::circuit_air::components::verify_bitwise_xor_12::LOG_SIZE,
        verify_bitwise_xor_4: crate::circuit_air::components::verify_bitwise_xor_4::LOG_SIZE,
        verify_bitwise_xor_7: crate::circuit_air::components::verify_bitwise_xor_7::LOG_SIZE,
        verify_bitwise_xor_9: crate::circuit_air::components::verify_bitwise_xor_9::LOG_SIZE,
        range_check_16: crate::circuit_air::components::range_check_16::LOG_SIZE,
    };

    let component_trace_polys = [
        eq_polys,
        qm31_ops_polys,
        triple_xor_polys,
        m_31_to_u_32_polys,
        blake_g_gate_polys,
        verify_bitwise_xor_8_polys,
        verify_bitwise_xor_12_polys,
        verify_bitwise_xor_4_polys,
        verify_bitwise_xor_7_polys,
        verify_bitwise_xor_9_polys,
        range_check_16_polys,
    ];
    for polys in component_trace_polys {
        polynomial_sink.extend_component(polys);
    }

    let output_values = ((U_VAR_IDX + 1)..(U_VAR_IDX + 1 + n_outputs))
        .map(|addr| context_values[addr])
        .collect_vec();

    Ok((
        CircuitClaim { output_values },
        log_sizes,
        CircuitInteractionClaimGenerator {
            eq_lookup_data,
            qm31_ops_lookup_data,
            triple_xor: triple_xor_interaction_claim_gen,
            m_31_to_u_32: m_31_to_u_32_interaction_claim_gen,
            blake_g_gate: blake_g_gate_interaction_claim_gen,
            verify_bitwise_xor_8: verify_bitwise_xor_8_interaction_claim_gen,
            verify_bitwise_xor_12: verify_bitwise_xor_12_interaction_claim_gen,
            verify_bitwise_xor_4: verify_bitwise_xor_4_interaction_claim_gen,
            verify_bitwise_xor_7: verify_bitwise_xor_7_interaction_claim_gen,
            verify_bitwise_xor_9: verify_bitwise_xor_9_interaction_claim_gen,
            range_check_16: range_check_16_interaction_claim_gen,
        },
    ))
}

pub struct CircuitInteractionClaimGenerator<'a, 'cache> {
    eq_lookup_data: EqLookupSource<'a, 'cache>,
    qm31_ops_lookup_data: Qm31OpsLookupSource<'a, 'cache>,
    triple_xor: TripleXorLookupSource<'cache>,
    m_31_to_u_32: M31ToU32LookupSource<'a, 'cache>,
    blake_g_gate: BlakeGGateLookupSource<'a, 'cache>,
    verify_bitwise_xor_8: verify_bitwise_xor_8::InteractionClaimGenerator,
    verify_bitwise_xor_12: verify_bitwise_xor_12::InteractionClaimGenerator,
    verify_bitwise_xor_4: verify_bitwise_xor_4::InteractionClaimGenerator,
    verify_bitwise_xor_7: verify_bitwise_xor_7::InteractionClaimGenerator,
    verify_bitwise_xor_9: verify_bitwise_xor_9::InteractionClaimGenerator,
    range_check_16: range_check_16::InteractionClaimGenerator,
}

struct OwnedNativeInteractionGenerators {
    blake_g_gate: blake_g_gate::InteractionClaimGenerator,
    verify_bitwise_xor_8: verify_bitwise_xor_8::InteractionClaimGenerator,
    verify_bitwise_xor_12: verify_bitwise_xor_12::InteractionClaimGenerator,
    verify_bitwise_xor_4: verify_bitwise_xor_4::InteractionClaimGenerator,
    verify_bitwise_xor_7: verify_bitwise_xor_7::InteractionClaimGenerator,
    verify_bitwise_xor_9: verify_bitwise_xor_9::InteractionClaimGenerator,
    range_check_16: range_check_16::InteractionClaimGenerator,
}

pub(crate) struct PagedCircuitInteractionClaimGenerator<'cache> {
    eq: eq::PagedLookupGenerator<'cache>,
    qm31_ops: qm31_ops::PagedLookupGenerator<'cache>,
    triple_xor: triple_xor::PagedLookupGenerator<'cache>,
    m31: m_31_to_u_32::PagedLookupGenerator<'cache>,
    native: OwnedNativeInteractionGenerators,
    context_digest: [u8; 32],
    component_log_sizes: PerComponent<u32>,
}

impl<'cache> CircuitInteractionClaimGenerator<'_, 'cache> {
    fn into_paged(
        self,
        context_digest: [u8; 32],
        component_log_sizes: PerComponent<u32>,
    ) -> Result<PagedCircuitInteractionClaimGenerator<'cache>, CommitmentTreeStorageError> {
        let eq = match self.eq_lookup_data {
            EqLookupSource::Paged(generator) => generator,
            _ => {
                return Err(paged_trace_error(
                    "paged trace retained a borrowed or resident Eq generator",
                ));
            }
        };
        let qm31_ops = match self.qm31_ops_lookup_data {
            Qm31OpsLookupSource::Paged(generator) => generator,
            _ => {
                return Err(paged_trace_error(
                    "paged trace retained a borrowed or resident QM31 generator",
                ));
            }
        };
        let triple_xor = match self.triple_xor {
            TripleXorLookupSource::Paged(generator) => generator,
            _ => {
                return Err(paged_trace_error(
                    "paged trace retained a resident Triple-XOR generator",
                ));
            }
        };
        let m_31_to_u_32 = match self.m_31_to_u_32 {
            M31ToU32LookupSource::Paged(generator) => generator,
            _ => return Err(paged_trace_error("paged trace retained a borrowed M31 generator")),
        };
        let blake_g_gate = match self.blake_g_gate {
            BlakeGGateLookupSource::InMemory(generator) => generator,
            _ => {
                return Err(paged_trace_error("paged trace retained a borrowed Blake G generator"));
            }
        };
        Ok(PagedCircuitInteractionClaimGenerator {
            eq,
            qm31_ops,
            triple_xor,
            m31: m_31_to_u_32,
            context_digest,
            component_log_sizes,
            native: OwnedNativeInteractionGenerators {
                blake_g_gate,
                verify_bitwise_xor_8: self.verify_bitwise_xor_8,
                verify_bitwise_xor_12: self.verify_bitwise_xor_12,
                verify_bitwise_xor_4: self.verify_bitwise_xor_4,
                verify_bitwise_xor_7: self.verify_bitwise_xor_7,
                verify_bitwise_xor_9: self.verify_bitwise_xor_9,
                range_check_16: self.range_check_16,
            },
        })
    }
}

pub(crate) struct PreparedPagedInteractionTrace {
    pub(crate) claim: CircuitInteractionClaim,
    pub(crate) columns: Vec<TraceColumn>,
}

fn write_owned_native_interaction_components<S: ComponentPolynomialSink>(
    generators: OwnedNativeInteractionGenerators,
    polynomial_sink: &mut S,
    interaction_elements: &CircuitInteractionElements,
    twiddles: &TwiddleTree<SimdBackend>,
) -> PerComponent<circuit_verifier::circuit_claim::ClaimedSum> {
    let mut claimed_sums = PerComponent::default();
    macro_rules! write_component {
        ($component:ident) => {{
            let (trace, claim) = generators
                .$component
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            polynomial_sink.extend_component(SimdBackend::interpolate_columns(trace, twiddles));
            claimed_sums.$component = claim.claimed_sum;
        }};
    }
    // Triple-XOR and M31-to-u32 are emitted through bounded private page stores.
    polynomial_sink.extend_component(vec![]);
    polynomial_sink.extend_component(vec![]);
    write_component!(blake_g_gate);
    write_component!(verify_bitwise_xor_8);
    write_component!(verify_bitwise_xor_12);
    write_component!(verify_bitwise_xor_4);
    write_component!(verify_bitwise_xor_7);
    write_component!(verify_bitwise_xor_9);
    write_component!(range_check_16);
    claimed_sums
}

pub(crate) fn prepare_paged_interaction_trace(
    component_log_sizes: &PerComponent<u32>,
    generators: PagedCircuitInteractionClaimGenerator<'_>,
    interaction_elements: &CircuitInteractionElements,
    twiddles: &TwiddleTree<SimdBackend>,
    private_destination: impl AsRef<Path>,
    private_scratch: impl AsRef<Path>,
    budget: TransactionPrivateLogupStoreBudget,
    maximum_native_polynomial_bytes: usize,
) -> Result<PreparedPagedInteractionTrace, CommitmentTreeStorageError> {
    if *component_log_sizes != generators.component_log_sizes {
        return Err(paged_trace_error("interaction shape differs from the prepared base trace"));
    }
    if component_log_sizes.into_array().iter().any(|log_size| !(4..=30).contains(log_size)) {
        return Err(paged_trace_error("interaction trace is outside the SIMD circle domain"));
    }
    let [_, interaction_logs] =
        circuit_verifier::circuit_claim::column_log_sizes_per_tree(component_log_sizes);
    let component_counts =
        circuit_verifier::statement::all_circuit_components::<circuits::ivalue::NoValue>()
            .values()
            .map(|component| component.interaction_columns())
            .collect::<Vec<_>>();
    let native_bytes = component_log_sizes
        .into_array()
        .into_iter()
        .zip(component_counts)
        .enumerate()
        .filter(|(component, _)| !matches!(component, 0 | 1 | 2 | 3))
        .try_fold(0usize, |bytes, (_, (log_size, columns))| {
            let rows = 1usize.checked_shl(log_size)?;
            let domain = stwo::core::poly::circle::CanonicCoset::new(log_size).circle_domain();
            if !domain.half_coset.is_doubling_of(twiddles.root_coset) {
                return None;
            }
            rows.checked_mul(columns)?.checked_mul(4)?.checked_add(bytes)
        })
        .ok_or_else(|| {
            paged_trace_error("native interaction size or twiddle coverage is invalid")
        })?;
    if native_bytes > maximum_native_polynomial_bytes {
        return Err(paged_trace_error(format!(
            "native interaction polynomials need {native_bytes} bytes; limit is \
             {maximum_native_polynomial_bytes}"
        )));
    }
    let eq_pages =
        transaction_private_logup_page_values(component_log_sizes.eq).map_err(paged_trace_error)?;
    let qm31_pages = transaction_private_logup_page_values(component_log_sizes.qm31_ops)
        .map_err(paged_trace_error)?;
    let eq_bytes = TransactionInteractionStoreLayout {
        row_count: 1usize << component_log_sizes.eq,
        column_count: 1,
        page_values: eq_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let qm31_bytes = TransactionInteractionStoreLayout {
        row_count: 1usize << component_log_sizes.qm31_ops,
        column_count: 2,
        page_values: qm31_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let triple_xor_pages = transaction_private_logup_page_values(component_log_sizes.triple_xor)
        .map_err(paged_trace_error)?;
    let triple_xor_bytes = TransactionInteractionStoreLayout {
        row_count: 1usize << component_log_sizes.triple_xor,
        column_count: 6,
        page_values: triple_xor_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    let m31_pages = transaction_private_logup_page_values(component_log_sizes.m_31_to_u_32)
        .map_err(paged_trace_error)?;
    let m31_bytes = TransactionInteractionStoreLayout {
        row_count: 1usize << component_log_sizes.m_31_to_u_32,
        column_count: 3,
        page_values: m31_pages,
    }
    .encoded_size_bytes()
    .map_err(paged_trace_error)?;
    if eq_bytes
        .checked_add(qm31_bytes)
        .and_then(|bytes| bytes.checked_add(triple_xor_bytes))
        .and_then(|bytes| bytes.checked_add(m31_bytes))
        .is_none_or(|bytes| bytes > budget.maximum_final_bytes)
    {
        return Err(paged_trace_error(
            "private interaction traces exceed their explicit SSD budget",
        ));
    }
    let PagedCircuitInteractionClaimGenerator {
        eq,
        qm31_ops,
        triple_xor,
        m31,
        native,
        context_digest,
        ..
    } = generators;
    let (eq_store, eq_sum) = eq::write_interaction_trace_pages(
        component_log_sizes.eq,
        eq,
        &interaction_elements.common_lookup_elements,
        private_destination.as_ref().join("eq-interaction"),
        private_scratch.as_ref().join("eq"),
        eq_pages,
        budget,
    )
    .map_err(paged_trace_error)?;
    let (m31_store, m31_sum) = m_31_to_u_32::write_interaction_trace_pages(
        component_log_sizes.m_31_to_u_32,
        m31,
        &interaction_elements.common_lookup_elements,
        private_destination.as_ref().join("m31-interaction"),
        private_scratch.as_ref().join("m31"),
        m31_pages,
        budget,
    )
    .map_err(paged_trace_error)?;
    let (triple_xor_store, triple_xor_sum) = triple_xor::write_interaction_trace_pages(
        component_log_sizes.triple_xor,
        triple_xor,
        &interaction_elements.common_lookup_elements,
        private_destination.as_ref().join("triple-xor-interaction"),
        private_scratch.as_ref().join("triple-xor"),
        triple_xor_pages,
        budget,
    )
    .map_err(paged_trace_error)?;
    let (qm31_store, qm31_sum) = qm31_ops::write_interaction_trace_pages(
        component_log_sizes.qm31_ops,
        qm31_ops,
        &interaction_elements.common_lookup_elements,
        private_destination.as_ref().join("qm31-interaction"),
        private_scratch.as_ref().join("qm31"),
        qm31_pages,
        budget,
    )
    .map_err(paged_trace_error)?;
    let mut columns = TraceColumn::secure_coordinates(Arc::new(eq_store), &context_digest)?;
    if columns.len() != 4 {
        return Err(paged_trace_error("paged Eq interaction has the wrong coordinate count"));
    }
    let qm31_columns = TraceColumn::secure_coordinates(Arc::new(qm31_store), &context_digest)?;
    if qm31_columns.len() != 8 {
        return Err(paged_trace_error("paged QM31 interaction has the wrong coordinate count"));
    }
    columns.extend(qm31_columns);
    let mut native_polynomials =
        Vec::with_capacity(circuit_verifier::circuit_components::N_COMPONENTS - 2);
    let mut claimed_sums = write_owned_native_interaction_components(
        native,
        &mut native_polynomials,
        interaction_elements,
        twiddles,
    );
    claimed_sums.eq = eq_sum;
    claimed_sums.qm31_ops = qm31_sum;
    claimed_sums.triple_xor = triple_xor_sum;
    claimed_sums.m_31_to_u_32 = m31_sum;
    let mut triple_xor_columns =
        Some(TraceColumn::secure_coordinates(Arc::new(triple_xor_store), &context_digest)?);
    let mut m31_columns =
        Some(TraceColumn::secure_coordinates(Arc::new(m31_store), &context_digest)?);
    for (index, polynomials) in native_polynomials.into_iter().enumerate() {
        if index == 0 || index == 1 {
            if !polynomials.is_empty() {
                return Err(paged_trace_error(
                    "paged private interaction retained resident polynomials",
                ));
            }
            if index == 0 {
                let triple_xor_columns =
                    triple_xor_columns.take().expect("one Triple-XOR component");
                if triple_xor_columns.len() != 24 {
                    return Err(paged_trace_error(
                        "paged Triple-XOR interaction has the wrong coordinate count",
                    ));
                }
                columns.extend(triple_xor_columns);
                continue;
            }
            let m31_columns = m31_columns.take().expect("one M31 component");
            if m31_columns.len() != 12 {
                return Err(paged_trace_error(
                    "paged M31 interaction has the wrong coordinate count",
                ));
            }
            columns.extend(m31_columns);
        } else {
            columns.extend(polynomials.into_iter().map(TraceColumn::Polynomial));
        }
    }
    if columns.iter().map(TraceColumn::log_size).ne(interaction_logs) {
        return Err(paged_trace_error(
            "paged interaction columns differ from the canonical AIR layout",
        ));
    }
    Ok(PreparedPagedInteractionTrace { claim: CircuitInteractionClaim { claimed_sums }, columns })
}

pub fn write_interaction_trace<'a, 'cache, MC: MerkleChannel>(
    component_log_sizes: &PerComponent<u32>,
    circuit_interaction_claim_generator: CircuitInteractionClaimGenerator<'a, 'cache>,
    tree_builder: &mut TreeBuilder<'_, '_, SimdBackend, MC>,
    interaction_elements: &CircuitInteractionElements,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<CircuitInteractionClaim, PersistentPreprocessedCacheError>
where
    SimdBackend: BackendForChannel<MC>,
{
    write_interaction_trace_to_sink(
        component_log_sizes,
        circuit_interaction_claim_generator,
        tree_builder,
        interaction_elements,
        twiddles,
    )
}

fn write_interaction_trace_to_sink<'a, 'cache, S: ComponentPolynomialSink>(
    component_log_sizes: &PerComponent<u32>,
    circuit_interaction_claim_generator: CircuitInteractionClaimGenerator<'a, 'cache>,
    polynomial_sink: &mut S,
    interaction_elements: &CircuitInteractionElements,
    twiddles: &TwiddleTree<SimdBackend>,
) -> Result<CircuitInteractionClaim, PersistentPreprocessedCacheError> {
    // Extract log sizes before parallel section.
    let eq_log_size = component_log_sizes.eq;
    let qm31_ops_log_size = component_log_sizes.qm31_ops;
    let m_31_to_u_32_log_size = component_log_sizes.m_31_to_u_32;
    let blake_g_gate_log_size = component_log_sizes.blake_g_gate;

    // Write all interaction traces in parallel, including interpolation. The slots below start
    // default-initialized; each spawned task writes into its own disjoint field. Destructuring
    // `circuit_interaction_claim_generator` below forces every task to run, so no field is left
    // at its default.
    let mut all_polys = PerComponent::default();
    let mut claimed_sums = PerComponent::default();
    let mut eq_result = MaybeUninit::uninit();
    let mut qm31_ops_result = MaybeUninit::uninit();
    let mut triple_xor_result = MaybeUninit::uninit();
    let mut m_31_to_u_32_result = MaybeUninit::uninit();
    let mut blake_g_gate_result = MaybeUninit::uninit();
    scope(|s| {
        let CircuitInteractionClaimGenerator {
            eq_lookup_data,
            qm31_ops_lookup_data,
            triple_xor,
            m_31_to_u_32,
            blake_g_gate,
            verify_bitwise_xor_8,
            verify_bitwise_xor_12,
            verify_bitwise_xor_4,
            verify_bitwise_xor_7,
            verify_bitwise_xor_9,
            range_check_16,
        } = circuit_interaction_claim_generator;

        s.spawn(|_| {
            let result = match eq_lookup_data {
                EqLookupSource::InMemory(lookup_data) => Ok(eq::write_interaction_trace(
                    eq_log_size,
                    lookup_data,
                    &interaction_elements.common_lookup_elements,
                )),
                EqLookupSource::Persistent(lookup_data) => {
                    eq::write_interaction_trace_from_persistent(
                        eq_log_size,
                        lookup_data,
                        &interaction_elements.common_lookup_elements,
                    )
                }
                EqLookupSource::Paged(_) => Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "paged Eq interactions require the page-backed trace writer",
                )),
            }
            .map(|(trace, claimed_sum)| {
                (SimdBackend::interpolate_columns(trace, twiddles), claimed_sum)
            });
            eq_result.write(result);
        });
        s.spawn(|_| {
            let result = match qm31_ops_lookup_data {
                Qm31OpsLookupSource::InMemory(lookup_data) => {
                    Ok(qm31_ops::write_interaction_trace(
                        qm31_ops_log_size,
                        lookup_data,
                        &interaction_elements.common_lookup_elements,
                    ))
                }
                Qm31OpsLookupSource::Persistent(lookup_data) => {
                    qm31_ops::write_interaction_trace_from_persistent(
                        qm31_ops_log_size,
                        lookup_data,
                        &interaction_elements.common_lookup_elements,
                    )
                }
                Qm31OpsLookupSource::Paged(_) => {
                    Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "paged QM31 interactions require the page-backed trace writer",
                    ))
                }
            }
            .map(|(trace, claimed_sum)| {
                (SimdBackend::interpolate_columns(trace, twiddles), claimed_sum)
            });
            qm31_ops_result.write(result);
        });
        s.spawn(|_| {
            let result =
                match triple_xor {
                    TripleXorLookupSource::InMemory(generator) => Ok(generator
                        .write_interaction_trace(&interaction_elements.common_lookup_elements)),
                    TripleXorLookupSource::Paged(_) => {
                        Err(PersistentPreprocessedCacheError::InvalidFormat(
                            "paged Triple-XOR interaction requires the bounded private output path",
                        ))
                    }
                }
                .map(|(trace, claim)| {
                    (SimdBackend::interpolate_columns(trace, twiddles), claim.claimed_sum)
                });
            triple_xor_result.write(result);
        });
        s.spawn(|_| {
            let result =
                match m_31_to_u_32 {
                    M31ToU32LookupSource::InMemory(generator) => Ok(generator
                        .write_interaction_trace(&interaction_elements.common_lookup_elements)),
                    M31ToU32LookupSource::Persistent(generator) => {
                        m_31_to_u_32::write_interaction_trace_from_persistent(
                            m_31_to_u_32_log_size,
                            generator,
                            &interaction_elements.common_lookup_elements,
                        )
                    }
                    M31ToU32LookupSource::Paged(_) => {
                        Err(PersistentPreprocessedCacheError::InvalidFormat(
                            "paged M31 interaction requires the bounded private output path",
                        ))
                    }
                }
                .map(|(trace, claim)| {
                    (SimdBackend::interpolate_columns(trace, twiddles), claim.claimed_sum)
                });
            m_31_to_u_32_result.write(result);
        });
        s.spawn(|_| {
            let result =
                match blake_g_gate {
                    BlakeGGateLookupSource::InMemory(generator) => Ok(generator
                        .write_interaction_trace(&interaction_elements.common_lookup_elements)),
                    BlakeGGateLookupSource::Persistent(generator) => {
                        blake_g_gate::write_interaction_trace_from_persistent(
                            blake_g_gate_log_size,
                            generator,
                            &interaction_elements.common_lookup_elements,
                        )
                    }
                }
                .map(|(trace, claim)| {
                    (SimdBackend::interpolate_columns(trace, twiddles), claim.claimed_sum)
                });
            blake_g_gate_result.write(result);
        });
        s.spawn(|_| {
            let (trace, claim) = verify_bitwise_xor_8
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.verify_bitwise_xor_8 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.verify_bitwise_xor_8 = claim.claimed_sum;
        });
        s.spawn(|_| {
            let (trace, claim) = verify_bitwise_xor_12
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.verify_bitwise_xor_12 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.verify_bitwise_xor_12 = claim.claimed_sum;
        });
        s.spawn(|_| {
            let (trace, claim) = verify_bitwise_xor_4
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.verify_bitwise_xor_4 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.verify_bitwise_xor_4 = claim.claimed_sum;
        });
        s.spawn(|_| {
            let (trace, claim) = verify_bitwise_xor_7
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.verify_bitwise_xor_7 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.verify_bitwise_xor_7 = claim.claimed_sum;
        });
        s.spawn(|_| {
            let (trace, claim) = verify_bitwise_xor_9
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.verify_bitwise_xor_9 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.verify_bitwise_xor_9 = claim.claimed_sum;
        });
        s.spawn(|_| {
            let (trace, claim) = range_check_16
                .write_interaction_trace(&interaction_elements.common_lookup_elements);
            all_polys.range_check_16 = SimdBackend::interpolate_columns(trace, twiddles);
            claimed_sums.range_check_16 = claim.claimed_sum;
        });
    });

    // The large persistent paths may fail only after their complete cache
    // payload has been re-hashed. Do not commit either interaction trace until
    // both of those fail-closed checks have succeeded.
    let (eq_polys, eq_claimed_sum) = unsafe { eq_result.assume_init() }?;
    let (qm31_ops_polys, qm31_ops_claimed_sum) = unsafe { qm31_ops_result.assume_init() }?;
    let (triple_xor_polys, triple_xor_claimed_sum) = unsafe { triple_xor_result.assume_init() }?;
    let (m_31_to_u_32_polys, m_31_to_u_32_claimed_sum) =
        unsafe { m_31_to_u_32_result.assume_init() }?;
    let (blake_g_gate_polys, blake_g_gate_claimed_sum) =
        unsafe { blake_g_gate_result.assume_init() }?;
    all_polys.eq = eq_polys;
    claimed_sums.eq = eq_claimed_sum;
    all_polys.qm31_ops = qm31_ops_polys;
    claimed_sums.qm31_ops = qm31_ops_claimed_sum;
    all_polys.triple_xor = triple_xor_polys;
    claimed_sums.triple_xor = triple_xor_claimed_sum;
    all_polys.m_31_to_u_32 = m_31_to_u_32_polys;
    claimed_sums.m_31_to_u_32 = m_31_to_u_32_claimed_sum;
    all_polys.blake_g_gate = blake_g_gate_polys;
    claimed_sums.blake_g_gate = blake_g_gate_claimed_sum;

    // Commit the interaction columns.
    for polys in all_polys.into_array() {
        polynomial_sink.extend_component(polys);
    }

    Ok(CircuitInteractionClaim { claimed_sums })
}

#[cfg(test)]
mod tests {
    use circuit_common::N_RESERVED;
    use circuit_common::preprocessed::{PersistentPreprocessedCircuit, PreprocessedCircuit};
    use circuits::blake::m31_to_u32;
    use circuits::context::{Context, ValuesView};
    use circuits::eval;
    use circuits::ops::{eq, guess, pointwise_mul};
    use circuits::wrappers::M31Wrapper;
    use stwo::core::channel::MerkleChannel;
    use stwo::core::fields::m31::BaseField;
    use stwo::core::fields::qm31::QM31;
    use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
    use stwo::prover::CommitmentSchemeProver;
    use stwo::prover::backend::Column;
    use stwo::prover::backend::simd::column::BaseColumn;
    use stwo::prover::poly::BitReversedOrder;
    use stwo::prover::poly::circle::CircleEvaluation;

    use super::*;
    use crate::test_utils::default_circuit_pcs_config;

    fn trace_context() -> Context<QM31> {
        let mut context = Context::new(N_RESERVED);
        let left = guess(&mut context, QM31::from(5_u32));
        let right = guess(&mut context, QM31::from(8_u32));
        let sum = eval!(&mut context, (left) + (right));
        let difference = eval!(&mut context, (sum) - (left));
        let product = eval!(&mut context, (sum) * (difference));
        let pointwise = pointwise_mul(&mut context, product, right);
        eq(&mut context, pointwise, pointwise);
        let output = m31_to_u32(&mut context, M31Wrapper::new_unsafe(sum));
        context.set_outputs(&vec![*output.raw(); N_RESERVED]);
        context
    }

    #[test]
    fn persistent_large_component_trace_matches_the_in_memory_trace_boundary() {
        let mut assignment = trace_context().finalize(false);
        assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut assignment);

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("preprocessed");
        let binding = b"circuit-prover/persistent-trace-boundary/v1";
        let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            trace_context().finalize(false),
            &cache_path,
            binding,
        )
        .unwrap();
        let digest = cache.metadata().content_digest;
        drop(cache);
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &digest).unwrap();

        let persistent_large_columns = persistent_large_column_ids();
        let partial_trace = persistent.load_in_memory_except(&persistent_large_columns).unwrap();
        assert!(persistent_large_columns.iter().all(|id| !partial_trace.ids().contains(id)));

        assert_eq!(assignment.values().len(), persistent.metadata().n_vars);
        assert_eq!(in_memory.first_permutation_row, persistent.metadata().first_permutation_row);

        let pcs = default_circuit_pcs_config(in_memory.trace_log_size());
        let twiddles = SimdBackend::precompute_twiddles(
            stwo::core::poly::circle::CanonicCoset::new(
                in_memory.trace_log_size() + std::cmp::max(pcs.fri_config.log_blowup_factor, 1),
            )
            .circle_domain()
            .half_coset,
        );
        let trace_generator = TraceGenerator {
            qm31_ops_trace_generator: Qm31OpsTraceGenerator {
                first_permutation_row: in_memory.first_permutation_row,
            },
        };

        let mut in_memory_scheme =
            CommitmentSchemeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(pcs, &twiddles);
        let mut in_memory_channel = <Blake2sM31MerkleChannel as MerkleChannel>::C::default();
        let (in_memory_claim, in_memory_log_sizes, in_memory_generator) = {
            let mut tree_builder = in_memory_scheme.tree_builder();
            let result = write_trace(
                ValuesView::Chunked(assignment.values()),
                Arc::clone(&in_memory.preprocessed_trace),
                in_memory.n_outputs,
                &mut tree_builder,
                &trace_generator,
                &twiddles,
            );
            tree_builder.commit(&mut in_memory_channel);
            result
        };
        let in_memory_base_root = in_memory_scheme.roots()[0];

        let mut persistent_scheme =
            CommitmentSchemeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(pcs, &twiddles);
        let mut persistent_channel = <Blake2sM31MerkleChannel as MerkleChannel>::C::default();
        let (persistent_claim, persistent_log_sizes, persistent_generator) = {
            let mut tree_builder = persistent_scheme.tree_builder();
            let result = write_trace_with_persistent_large_columns(
                ValuesView::Chunked(assignment.values()),
                Arc::clone(&partial_trace),
                &persistent,
                in_memory.n_outputs,
                &mut tree_builder,
                &trace_generator,
                &twiddles,
            )
            .unwrap();
            tree_builder.commit(&mut persistent_channel);
            result
        };
        let persistent_base_root = persistent_scheme.roots()[0];

        assert_eq!(persistent_claim, in_memory_claim);
        assert_eq!(persistent_log_sizes, in_memory_log_sizes);
        assert_eq!(persistent_base_root, in_memory_base_root);

        let mut interaction_channel = <Blake2sM31MerkleChannel as MerkleChannel>::C::default();
        let interaction_elements = CircuitInteractionElements::draw(&mut interaction_channel);
        let in_memory_interaction = {
            let mut tree_builder = in_memory_scheme.tree_builder();
            let result = write_interaction_trace(
                &in_memory_log_sizes,
                in_memory_generator,
                &mut tree_builder,
                &interaction_elements,
                &twiddles,
            )
            .unwrap();
            tree_builder.commit(&mut in_memory_channel);
            result
        };
        let persistent_interaction = {
            let mut tree_builder = persistent_scheme.tree_builder();
            let result = write_interaction_trace(
                &persistent_log_sizes,
                persistent_generator,
                &mut tree_builder,
                &interaction_elements,
                &twiddles,
            )
            .unwrap();
            tree_builder.commit(&mut persistent_channel);
            result
        };

        assert_eq!(persistent_interaction, in_memory_interaction);
        assert_eq!(persistent_scheme.roots()[1], in_memory_scheme.roots()[1]);

        let mut late_failure_scheme =
            CommitmentSchemeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(pcs, &twiddles);
        let mut late_failure_channel = <Blake2sM31MerkleChannel as MerkleChannel>::C::default();
        let (late_failure_log_sizes, late_failure_generator) = {
            let mut tree_builder = late_failure_scheme.tree_builder();
            let (_claim, log_sizes, generator) = write_trace_with_persistent_large_columns(
                ValuesView::Chunked(assignment.values()),
                Arc::clone(&partial_trace),
                &persistent,
                in_memory.n_outputs,
                &mut tree_builder,
                &trace_generator,
                &twiddles,
            )
            .unwrap();
            tree_builder.commit(&mut late_failure_channel);
            (log_sizes, generator)
        };
        let late_failure_elements = CircuitInteractionElements::draw(&mut late_failure_channel);

        let blake_column_index = persistent
            .metadata()
            .columns
            .iter()
            .position(|column| column.id.id == "blake_g_gate_multiplicity")
            .expect("persistent cache contains the Blake G multiplicity column");
        let blake_payload = cache_path.join(format!("column-{blake_column_index:06}.bin"));
        let mut bytes = std::fs::read(&blake_payload).unwrap();
        *bytes.last_mut().expect("Blake G cache payload is nonempty") ^= 1;
        std::fs::write(&blake_payload, bytes).unwrap();

        let late_rejected = {
            let mut tree_builder = late_failure_scheme.tree_builder();
            write_interaction_trace(
                &late_failure_log_sizes,
                late_failure_generator,
                &mut tree_builder,
                &late_failure_elements,
                &twiddles,
            )
        };
        assert!(
            late_rejected.is_err(),
            "a modified Blake G cache payload must fail after the base commitment"
        );

        let mut rejected_scheme =
            CommitmentSchemeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(pcs, &twiddles);
        let rejected = {
            let mut tree_builder = rejected_scheme.tree_builder();
            write_trace_with_persistent_large_columns(
                ValuesView::Chunked(assignment.values()),
                Arc::clone(&partial_trace),
                &persistent,
                in_memory.n_outputs,
                &mut tree_builder,
                &trace_generator,
                &twiddles,
            )
        };
        assert!(rejected.is_err(), "a modified Blake G cache payload must fail before commitment");
    }

    fn assert_paged_columns_match_polynomials(
        actual: Vec<TraceColumn>,
        expected: Vec<ComponentPolynomials>,
        twiddles: &TwiddleTree<SimdBackend>,
    ) {
        let expected = expected.into_iter().flatten().collect::<Vec<_>>();
        assert_eq!(actual.len(), expected.len());
        for (actual, expected) in actual.into_iter().zip(expected) {
            let actual = match actual {
                TraceColumn::Polynomial(polynomial) => polynomial,
                TraceColumn::SecureCoordinate { store, column, coordinate } => {
                    let mut values = Vec::with_capacity(store.metadata().row_count);
                    for page in 0..store.page_count(column).unwrap() {
                        values.extend(
                            store
                                .read_page(column, page)
                                .unwrap()
                                .into_iter()
                                .map(|value| value.to_m31_array()[coordinate]),
                        );
                    }
                    CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                        stwo::core::poly::circle::CanonicCoset::new(values.len().ilog2())
                            .circle_domain(),
                        BaseColumn::from_cpu(&values),
                    )
                    .interpolate_with_twiddles(twiddles)
                }
            };
            assert_eq!(actual.coeffs.to_cpu(), expected.coeffs.to_cpu());
        }
    }

    #[test]
    fn paged_base_and_interaction_trace_match_legacy_after_witness_release() {
        let mut assignment = trace_context().finalize(false);
        assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let test_parent =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-artifacts");
        std::fs::create_dir_all(&test_parent).unwrap();
        let directory =
            tempfile::Builder::new().prefix("paged-trace-").tempdir_in(&test_parent).unwrap();
        let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            trace_context().finalize(false),
            directory.path().join("preprocessed"),
            b"circuit-prover/paged-trace-boundary/v1",
        )
        .unwrap();
        let twiddles = SimdBackend::precompute_twiddles(
            stwo::core::poly::circle::CanonicCoset::new(in_memory.trace_log_size().max(21))
                .circle_domain()
                .half_coset,
        );
        let trace_generator = TraceGenerator {
            qm31_ops_trace_generator: Qm31OpsTraceGenerator {
                first_permutation_row: in_memory.first_permutation_row,
            },
        };
        let mut channel = <Blake2sM31MerkleChannel as MerkleChannel>::C::default();
        let elements = CircuitInteractionElements::draw(&mut channel);
        let large = write_in_memory_large_components(
            ValuesView::Chunked(assignment.values()),
            Arc::clone(&in_memory.preprocessed_trace),
            &trace_generator,
            &twiddles,
        );
        let mut reference_base = Vec::new();
        let (reference_claim, reference_logs, reference_generator) =
            write_trace_after_large_components(
                ValuesView::Chunked(assignment.values()),
                Arc::clone(&in_memory.preprocessed_trace),
                in_memory.n_outputs,
                &mut reference_base,
                &twiddles,
                large,
                None,
                None,
                None,
            )
            .unwrap();
        let mut reference_interaction = Vec::new();
        let reference_interaction_claim = write_interaction_trace_to_sink(
            &reference_logs,
            reference_generator,
            &mut reference_interaction,
            &elements,
            &twiddles,
        )
        .unwrap();
        let shape = native_trace_shape(&cache).unwrap();
        let counts = native_trace_column_counts();
        let base_store_bytes = [
            (shape.eq, counts.eq / 4),
            (shape.qm31_ops, counts.qm31_ops / 4),
            (shape.triple_xor, counts.triple_xor / 4),
            (shape.m_31_to_u_32, counts.m_31_to_u_32 / 4),
        ]
        .into_iter()
        .try_fold(0_u64, |bytes, ((rows, log_size), columns)| {
            TransactionInteractionStoreLayout {
                row_count: rows,
                column_count: columns,
                page_values: transaction_private_logup_page_values(log_size).unwrap(),
            }
            .encoded_size_bytes()
            .map(|next| bytes + next)
        })
        .unwrap();
        let budget = PagedTracePreparationBudget {
            maximum_base_store_bytes: base_store_bytes,
            maximum_retained_preprocessed_bytes: 256 * 1024 * 1024,
            maximum_native_polynomial_bytes: 256 * 1024 * 1024,
        };
        let private_root = directory.path().join("attempt");
        let mut rejected_budget = budget;
        rejected_budget.maximum_base_store_bytes = 0;
        assert!(
            prepare_paged_base_trace(
                ValuesView::Chunked(assignment.values()),
                &cache,
                &trace_generator,
                &twiddles,
                &private_root,
                [41; 32],
                rejected_budget,
            )
            .is_err()
        );
        assert!(!private_root.exists());
        let discarded_root = directory.path().join("discarded-attempt");
        let discarded = prepare_paged_base_trace(
            ValuesView::Chunked(assignment.values()),
            &cache,
            &trace_generator,
            &twiddles,
            &discarded_root,
            [42; 32],
            budget,
        )
        .unwrap();
        assert!(discarded_root.join("eq-base").exists());
        assert!(discarded_root.join("m31-base").exists());
        drop(discarded);
        assert!(!discarded_root.exists());
        let prepared = prepare_paged_base_trace(
            ValuesView::Chunked(assignment.values()),
            &cache,
            &trace_generator,
            &twiddles,
            &private_root,
            [41; 32],
            budget,
        )
        .unwrap();
        assert_eq!(prepared.claim(), &reference_claim);
        assert_eq!(prepared.component_log_sizes(), &reference_logs);
        assert_eq!(prepared.cache_metadata(), cache.metadata());
        let triple_xor_start = counts.eq + counts.qm31_ops;
        assert!(
            prepared.columns[triple_xor_start..triple_xor_start + counts.triple_xor]
                .iter()
                .all(|column| matches!(column, TraceColumn::SecureCoordinate { .. })),
            "Triple-XOR base coordinates must be paged at their original component position"
        );
        let m31_start = counts.eq + counts.qm31_ops + counts.triple_xor;
        assert!(
            prepared.columns[m31_start..m31_start + counts.m_31_to_u_32]
                .iter()
                .all(|column| matches!(column, TraceColumn::SecureCoordinate { .. })),
            "M31 base coordinates must be paged at their original component position"
        );
        // This compiles only if no witness borrow escaped into the prepared trace.
        drop(assignment);
        let PreparedPagedBaseTrace {
            columns,
            interaction_generator,
            component_log_sizes,
            directory_guard,
            ..
        } = prepared;
        assert_paged_columns_match_polynomials(columns, reference_base, &twiddles);
        let interaction = prepare_paged_interaction_trace(
            &component_log_sizes,
            interaction_generator,
            &elements,
            &twiddles,
            private_root.join("interaction"),
            private_root.join("scratch"),
            TransactionPrivateLogupStoreBudget {
                maximum_scratch_bytes: 32 * 1024 * 1024,
                maximum_final_bytes: 16 * 1024 * 1024,
            },
            256 * 1024 * 1024,
        )
        .unwrap();
        assert_eq!(interaction.claim, reference_interaction_claim);
        assert_paged_columns_match_polynomials(
            interaction.columns,
            reference_interaction,
            &twiddles,
        );
        assert!(private_root.exists());
        drop(directory_guard);
        assert!(!private_root.exists());
    }

    #[test]
    fn private_attempt_directory_rejects_existing_data_and_cleans_only_its_own_path() {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-artifacts");
        std::fs::create_dir_all(&parent).unwrap();
        let root = tempfile::tempdir_in(parent).unwrap();
        let existing = root.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("preserve"), b"original").unwrap();
        assert!(PrivateTraceAttemptDirectory::create(&existing).is_err());
        assert_eq!(std::fs::read(existing.join("preserve")).unwrap(), b"original");
        let fresh = root.path().join("fresh");
        {
            let guard = PrivateTraceAttemptDirectory::create(&fresh).unwrap();
            std::fs::write(guard.path().join("private"), b"temporary").unwrap();
        }
        assert!(!fresh.exists());
        assert!(existing.join("preserve").exists());
    }
}
