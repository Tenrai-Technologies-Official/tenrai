use std::fmt;
use std::path::Path;

use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit,
    PersistentPreprocessedGroupVisitError,
};
use stwo_constraint_framework::{
    TransactionInteractionStoreContext, TransactionInteractionStoreError,
    TransactionInteractionStoreLayout, TransactionPrivateInteractionColumnWriter,
    TransactionPrivateInteractionStore, TransactionPrivateInteractionStoreWriter,
    TransactionPrivateLogupStoreBudget, accumulate_transaction_private_logup_page,
    transaction_private_logup_page_values, transaction_private_logup_prefix_scratch_bytes,
    write_transaction_private_logup_prefix,
};

use crate::circuit_air::components::eq::N_TRACE_COLUMNS;
use crate::witness::components::prelude::*;

pub type InputType = [M31; 4];
pub type PackedInputType = [PackedM31; 4];

const EQ_SECURE_TRACE_COLUMNS: usize = 1;
const _: () = assert!(N_TRACE_COLUMNS == EQ_SECURE_TRACE_COLUMNS * 4);

#[derive(Debug)]
pub(crate) enum PersistentEqPageTraceError {
    Cache(PersistentPreprocessedCacheError),
    Store(TransactionInteractionStoreError),
}

impl fmt::Display for PersistentEqPageTraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Store(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PersistentEqPageTraceError {}

impl From<PersistentPreprocessedCacheError> for PersistentEqPageTraceError {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}

impl From<TransactionInteractionStoreError> for PersistentEqPageTraceError {
    fn from(error: TransactionInteractionStoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug)]
enum PersistentEqPackedRowsError<E> {
    Cache(PersistentPreprocessedCacheError),
    Visitor(E),
}

fn collapse_persistent_eq_packed_rows_error(
    error: PersistentEqPackedRowsError<PersistentPreprocessedCacheError>,
) -> PersistentPreprocessedCacheError {
    match error {
        PersistentEqPackedRowsError::Cache(error) | PersistentEqPackedRowsError::Visitor(error) => {
            error
        }
    }
}

struct PersistentEqLayout {
    log_size: u32,
    n_rows: usize,
    in0_id: PreProcessedColumnId,
    in1_id: PreProcessedColumnId,
}

fn persistent_eq_layout(
    cache: &PersistentPreprocessedCircuit,
) -> Result<PersistentEqLayout, PersistentPreprocessedCacheError> {
    let in0_id = PreProcessedColumnId { id: "eq_in0_address".to_owned() };
    let in1_id = PreProcessedColumnId { id: "eq_in1_address".to_owned() };
    let column_len =
        |id: &PreProcessedColumnId| -> Result<usize, PersistentPreprocessedCacheError> {
            cache
                .metadata()
                .columns
                .iter()
                .find(|column| column.id == *id)
                .map(|column| column.len)
                .ok_or_else(|| PersistentPreprocessedCacheError::ColumnNotFound {
                    column: id.id.clone(),
                })
        };
    let n_rows = column_len(&in0_id)?;
    if column_len(&in1_id)? != n_rows {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent address columns have different logical lengths",
        ));
    }
    if n_rows == 0 || n_rows < N_LANES || !n_rows.is_power_of_two() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent address columns have an invalid logical length",
        ));
    }
    Ok(PersistentEqLayout { log_size: n_rows.ilog2(), n_rows, in0_id, in1_id })
}

/// Reads both cache-backed Eq address columns in lockstep, carrying partial
/// SIMD rows over segment boundaries. Values passed to the visitor remain
/// provisional until the source payloads' digests have been checked.
fn visit_persistent_eq_packed_rows<E>(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentEqLayout,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; 2]) -> Result<(), E>,
) -> Result<(), PersistentEqPackedRowsError<E>> {
    let mut expected_offset = 0;
    let mut pending_addresses = [[0_u32; N_LANES]; 2];
    let mut pending_len = 0;
    let mut packed_row = 0;
    cache
        .try_visit_verified_segmented_m31_group(
            [&layout.in0_id, &layout.in1_id],
            |offset, columns| -> Result<(), PersistentEqPackedRowsError<E>> {
                if offset != expected_offset {
                    return Err(PersistentEqPackedRowsError::Cache(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "Eq persistent address stream has a gap or overlap",
                        ),
                    ));
                }
                if columns[0].len() != columns[1].len() {
                    return Err(PersistentEqPackedRowsError::Cache(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "Eq persistent address columns have different segment lengths",
                        ),
                    ));
                }
                for (&in0_address, &in1_address) in columns[0].iter().zip(columns[1]) {
                    pending_addresses[0][pending_len] = in0_address;
                    pending_addresses[1][pending_len] = in1_address;
                    pending_len += 1;
                    if pending_len != N_LANES {
                        continue;
                    }
                    visit(packed_row, pending_addresses)
                        .map_err(PersistentEqPackedRowsError::Visitor)?;
                    packed_row += 1;
                    pending_len = 0;
                }
                expected_offset = expected_offset.checked_add(columns[0].len()).ok_or(
                    PersistentEqPackedRowsError::Cache(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "Eq persistent stream length overflows",
                        ),
                    ),
                )?;
                Ok(())
            },
        )
        .map_err(|error| match error {
            PersistentPreprocessedGroupVisitError::Cache(error) => {
                PersistentEqPackedRowsError::Cache(error)
            }
            PersistentPreprocessedGroupVisitError::Visitor(error) => error,
        })?;
    if expected_offset != layout.n_rows || pending_len != 0 || packed_row != layout.n_rows / N_LANES
    {
        return Err(PersistentEqPackedRowsError::Cache(
            PersistentPreprocessedCacheError::InvalidFormat(
                "Eq persistent address stream did not fill the expected trace shape",
            ),
        ));
    }
    Ok(())
}

fn persistent_eq_inputs(
    addresses: &[[u32; N_LANES]; 2],
    context_values: &ValuesView<'_>,
) -> Result<PackedInputType, PersistentPreprocessedCacheError> {
    for &address in addresses.iter().flatten() {
        if address_index(address) >= context_values.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Eq persistent address stream contains an out-of-bounds address",
            ));
        }
    }
    #[cfg(debug_assertions)]
    for (&in0_address, &in1_address) in addresses[0].iter().zip(addresses[1].iter()) {
        assert_eq!(
            context_values[address_index(in0_address)],
            context_values[address_index(in1_address)],
            "Eq gate: in0 and in1 must have equal values"
        );
    }
    Ok(std::array::from_fn(|limb| {
        PackedM31::from_array(std::array::from_fn(|lane| {
            context_values[address_index(addresses[0][lane])].to_m31_array()[limb]
        }))
    }))
}

fn persistent_eq_lookup_terms(
    addresses: &[[u32; N_LANES]; 2],
    input: PackedInputType,
) -> [[PackedM31; 6]; 2] {
    let relation = PackedM31::broadcast(M31::from(378353459));
    let row = |addresses: &[u32; N_LANES]| {
        [
            relation,
            PackedM31::from_array(std::array::from_fn(|lane| M31::from(addresses[lane]))),
            input[0],
            input[1],
            input[2],
            input[3],
        ]
    };
    [row(&addresses[0]), row(&addresses[1])]
}

/// Retrieves the component's inputs from the context values, using the addresses provided in the
/// preprocessed trace.
pub fn extract_component_inputs<'a>(
    in0_address: &[u32],
    in1_address: &[u32],
    context_values: impl Into<ValuesView<'a>>,
) -> Vec<InputType> {
    let context_values = context_values.into();
    let n_rows = in0_address.len();
    assert_eq!(n_rows, in1_address.len());

    // Sanity check that the inputs are equal
    #[cfg(debug_assertions)]
    (in0_address.par_iter(), in1_address.par_iter()).into_par_iter().for_each(
        |(in0_address, in1_address)| {
            assert_eq!(
                context_values[address_index(*in0_address)],
                context_values[address_index(*in1_address)],
                "Eq gate: in0 and in1 must have equal values"
            );
        },
    );

    (in0_address.par_iter(), in1_address.par_iter())
        .into_par_iter()
        .map(|(&in0, &in1)| {
            // The second value is only compared in debug builds, but its
            // address must be valid in every build profile.
            assert!(
                address_index(in1) < context_values.len(),
                "Eq gate: in1 address out of bounds"
            );
            context_values[address_index(in0)].to_m31_array()
        })
        .collect()
}

pub fn write_trace<'a>(
    context_values: impl Into<ValuesView<'a>>,
    preprocessed_trace: &PreProcessedTrace,
) -> (ComponentTrace<N_TRACE_COLUMNS>, u32, LookupData) {
    let in0_address =
        preprocessed_trace.get_column(&PreProcessedColumnId { id: "eq_in0_address".to_owned() });
    let in1_address =
        preprocessed_trace.get_column(&PreProcessedColumnId { id: "eq_in1_address".to_owned() });

    let inputs = extract_component_inputs(in0_address, in1_address, context_values);

    let n_rows = inputs.len();
    assert_ne!(n_rows, 0);
    assert!(n_rows >= N_LANES);
    assert!(n_rows.is_power_of_two());
    let log_size = n_rows.ilog2();

    let packed_inputs = pack_values(&inputs);

    let preprocessed_columns = [in0_address, in1_address]
        .into_iter()
        .map(|col| Col::<SimdBackend, M31>::from_iter(col.iter().map(|&x| M31::from(x))).data)
        .collect_vec();

    let (trace, lookup_data) = write_trace_simd(packed_inputs, preprocessed_columns);

    (trace, log_size, lookup_data)
}

/// Builds the Eq component trace from the two persistent preprocessed address
/// columns without materializing either complete column in memory.
///
/// The cache reader checks both source payloads before returning success. Trace
/// rows built while it streams are therefore provisional: any cache error
/// drops them with this result and they never reach the commitment path.
pub(crate) fn write_trace_from_persistent_eq_addresses<'a, 'cache>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &'cache PersistentPreprocessedCircuit,
) -> Result<
    (ComponentTrace<N_TRACE_COLUMNS>, u32, PersistentLookupGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
> {
    let layout = persistent_eq_layout(cache)?;
    let context_values = context_values.into();
    let mut trace = ComponentTrace::<N_TRACE_COLUMNS>::zeroed(layout.log_size);
    let mut trace_rows = trace.iter_mut();

    visit_persistent_eq_packed_rows(cache, &layout, |_, addresses| {
        let input = persistent_eq_inputs(&addresses, &context_values)?;
        let row = trace_rows.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent address stream has too many rows",
        ))?;
        *row[0] = input[0];
        *row[1] = input[1];
        *row[2] = input[2];
        *row[3] = input[3];
        Ok(())
    })
    .map_err(collapse_persistent_eq_packed_rows_error)?;
    if trace_rows.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent address stream did not fill the expected trace shape",
        ));
    }
    Ok((
        trace,
        layout.log_size,
        PersistentLookupGenerator { context_values, cache, log_size: layout.log_size },
    ))
}

fn flush_private_eq_trace_page(
    writers: &mut [TransactionPrivateInteractionColumnWriter; EQ_SECURE_TRACE_COLUMNS],
    pages: &mut [Vec<SecureField>; EQ_SECURE_TRACE_COLUMNS],
) -> Result<(), TransactionInteractionStoreError> {
    let rows = pages[0].len();
    if rows == 0 || pages.iter().any(|page| page.len() != rows) {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "Eq private trace pages have inconsistent row counts",
        ));
    }
    for (writer, page) in writers.iter_mut().zip(pages.iter()) {
        writer.write_page(page)?;
    }
    for page in pages {
        page.clear();
    }
    Ok(())
}

/// Emits the four native Eq base columns as one page-bounded secure-field
/// column. The returned store contains transaction-private witness material;
/// it is not public preprocessing and retains no context-value reference.
pub(crate) fn write_trace_pages_from_persistent_eq_addresses<'a>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &PersistentPreprocessedCircuit,
    private_destination: impl AsRef<Path>,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
) -> Result<(TransactionPrivateInteractionStore, ComponentLogSize), PersistentEqPageTraceError> {
    let layout = persistent_eq_layout(cache)?;
    let context_values = context_values.into();
    let store_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: EQ_SECURE_TRACE_COLUMNS,
        page_values,
    };
    let mut store_writer = TransactionPrivateInteractionStoreWriter::begin(
        private_destination,
        nonsecret_context,
        store_layout,
    )?;
    let mut pages: [Vec<SecureField>; EQ_SECURE_TRACE_COLUMNS] =
        std::array::from_fn(|_| Vec::with_capacity(page_values));
    let mut source_error = None;
    let write_result = store_writer.write_column_group::<EQ_SECURE_TRACE_COLUMNS>(|writers| {
        let visit_result = visit_persistent_eq_packed_rows(cache, &layout, |_, addresses| {
            let input = match persistent_eq_inputs(&addresses, &context_values) {
                Ok(input) => input,
                Err(error) => {
                    source_error = Some(error);
                    return Err(TransactionInteractionStoreError::InvalidFormat(
                        "Eq persistent source failed while writing private trace pages",
                    ));
                }
            };
            let limbs = input.map(|coordinate| coordinate.to_array());
            for lane in 0..N_LANES {
                pages[0].push(SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    limbs[coordinate][lane]
                })));
                if pages[0].len() == page_values {
                    flush_private_eq_trace_page(writers, &mut pages)?;
                }
            }
            Ok(())
        });
        match visit_result {
            Ok(()) => {}
            Err(PersistentEqPackedRowsError::Cache(error)) => {
                source_error = Some(error);
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "Eq persistent source failed while writing private trace pages",
                ));
            }
            Err(PersistentEqPackedRowsError::Visitor(error)) => return Err(error),
        }
        if pages.iter().any(|page| page.len() != pages[0].len()) {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "Eq private trace pages have inconsistent row counts",
            ));
        }
        if !pages[0].is_empty() {
            flush_private_eq_trace_page(writers, &mut pages)?;
        }
        Ok(())
    });
    if let Some(error) = source_error {
        return Err(PersistentEqPageTraceError::Cache(error));
    }
    write_result?;
    Ok((store_writer.finish()?, layout.log_size))
}

fn write_trace_simd(
    inputs: Vec<PackedInputType>,
    preprocessed_columns: Vec<Vec<PackedM31>>,
) -> (ComponentTrace<N_TRACE_COLUMNS>, LookupData) {
    let m31_gate_relation_id = PackedM31::broadcast(M31::from(378353459));
    let log_n_packed_rows = inputs.len().ilog2();
    let log_size = log_n_packed_rows + LOG_N_LANES;
    let (mut trace, mut lookup_data) = unsafe {
        (
            ComponentTrace::<N_TRACE_COLUMNS>::uninitialized(log_size),
            LookupData::uninitialized(log_n_packed_rows),
        )
    };

    let [in0_address, in1_address] = preprocessed_columns.try_into().unwrap();

    (trace.par_iter_mut(), lookup_data.par_iter_mut(), inputs.into_par_iter())
        .into_par_iter()
        .enumerate()
        .for_each(|(row_index, (row, lookup_data, input))| {
            let in0_address = in0_address[row_index];
            let in1_address = in1_address[row_index];

            let in_col0 = input[0];
            *row[0] = in_col0;
            let in_col1 = input[1];
            *row[1] = in_col1;
            let in_col2 = input[2];
            *row[2] = in_col2;
            let in_col3 = input[3];
            *row[3] = in_col3;
            *lookup_data.in_0 =
                [m31_gate_relation_id, in0_address, in_col0, in_col1, in_col2, in_col3];
            *lookup_data.in_1 =
                [m31_gate_relation_id, in1_address, in_col0, in_col1, in_col2, in_col3];
        });

    (trace, lookup_data)
}

#[derive(Uninitialized, IterMut, ParIterMut)]
pub struct LookupData {
    in_0: Vec<[PackedM31; 6]>,
    in_1: Vec<[PackedM31; 6]>,
}

/// Defers the Eq interaction trace until the lookup challenges are available
/// while retaining only a verified persistent-cache handle. In particular it
/// does not retain the large packed lookup arrays used by the legacy
/// in-memory path.
pub(crate) struct PersistentLookupGenerator<'a, 'cache> {
    context_values: ValuesView<'a>,
    cache: &'cache PersistentPreprocessedCircuit,
    log_size: u32,
}

/// Owns only verified base pages and immutable static data after witness release.
pub(crate) struct PagedLookupGenerator<'cache> {
    cache: &'cache PersistentPreprocessedCircuit,
    base: Arc<TransactionPrivateInteractionStore>,
    log_size: ComponentLogSize,
    nonsecret_context: TransactionInteractionStoreContext,
}

impl<'cache> PagedLookupGenerator<'cache> {
    pub(crate) fn new(
        cache: &'cache PersistentPreprocessedCircuit,
        base: Arc<TransactionPrivateInteractionStore>,
        log_size: ComponentLogSize,
        nonsecret_context: TransactionInteractionStoreContext,
    ) -> Result<Self, PersistentEqPageTraceError> {
        let layout = persistent_eq_layout(cache)?;
        if layout.log_size != log_size
            || base.metadata().row_count != layout.n_rows
            || base.metadata().column_count != EQ_SECURE_TRACE_COLUMNS
            || base.metadata().page_values != transaction_private_logup_page_values(log_size)?
        {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "Eq private lookup base store does not match the cache and SIMD page layout",
            )
            .into());
        }
        if !base.is_bound_to_context(nonsecret_context) {
            return Err(TransactionInteractionStoreError::ContextMismatch.into());
        }
        Ok(Self { cache, base, log_size, nonsecret_context })
    }
}

/// Replays the two static address columns once against the owned base pages,
/// then applies the existing last-column coset prefix without witness views.
pub(crate) fn write_interaction_trace_pages(
    log_size: ComponentLogSize,
    generator: PagedLookupGenerator<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
    destination: impl AsRef<Path>,
    scratch: impl AsRef<Path>,
    page_values: usize,
    budget: TransactionPrivateLogupStoreBudget,
) -> Result<(TransactionPrivateInteractionStore, ClaimedSum), PersistentEqPageTraceError> {
    let page_length = transaction_private_logup_page_values(log_size)?;
    if generator.log_size != log_size || page_values != page_length {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "Eq private interaction page shape differs from its base trace",
        )
        .into());
    }
    let layout = persistent_eq_layout(generator.cache)?;
    let output_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: 1,
        page_values,
    };
    let raw_bytes = output_layout.encoded_size_bytes()?;
    let prefix_bytes = transaction_private_logup_prefix_scratch_bytes(log_size)?;
    let required_scratch = raw_bytes.checked_add(prefix_bytes).ok_or(
        TransactionInteractionStoreError::InvalidLayout("Eq interaction scratch budget overflows"),
    )?;
    if required_scratch > budget.maximum_scratch_bytes || raw_bytes > budget.maximum_final_bytes {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "Eq private interaction exceeds its explicit SSD budget",
        )
        .into());
    }
    let mut output = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        generator.nonsecret_context,
        output_layout,
    )?;
    let mut raw = TransactionPrivateInteractionStoreWriter::begin_for_same_context(
        scratch.as_ref().join("eq-raw"),
        &output,
        output_layout,
    )?;
    let mut numerator = Vec::with_capacity(page_values / N_LANES);
    let mut denominator = Vec::with_capacity(page_values / N_LANES);
    let mut base_page = Vec::new();
    let mut replay_error = None;
    let write_result = raw.write_column(0, |writer| {
        let result = visit_persistent_eq_packed_rows(
            generator.cache,
            &layout,
            |packed_row, addresses| -> Result<(), PersistentEqPageTraceError> {
                let scalar_row = packed_row * N_LANES;
                let offset = scalar_row % page_values;
                let page = scalar_row / page_values;
                if offset == 0 {
                    base_page = generator.base.read_page(0, page)?;
                    if base_page.len() != page_values {
                        return Err(TransactionInteractionStoreError::InvalidFormat(
                            "Eq private base page has a different row count",
                        )
                        .into());
                    }
                }
                let input = PackedQM31::from_array(
                    base_page[offset..offset + N_LANES]
                        .try_into()
                        .expect("Eq SIMD base page alignment"),
                )
                .into_packed_m31s();
                let terms = persistent_eq_lookup_terms(&addresses, input);
                let denom0: PackedQM31 = common_lookup_elements.combine(&terms[0]);
                let denom1: PackedQM31 = common_lookup_elements.combine(&terms[1]);
                numerator.push(denom0 + denom1);
                denominator.push(denom0 * denom1);
                if offset + N_LANES == page_values {
                    let accumulated = accumulate_transaction_private_logup_page(
                        log_size,
                        page * page_values,
                        &numerator,
                        &denominator,
                        None,
                    )?;
                    writer.write_page(&accumulated)?;
                    numerator.clear();
                    denominator.clear();
                }
                Ok(())
            },
        );
        if let Err(error) = result {
            replay_error = Some(match error {
                PersistentEqPackedRowsError::Cache(error) => {
                    PersistentEqPageTraceError::Cache(error)
                }
                PersistentEqPackedRowsError::Visitor(error) => error,
            });
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "Eq private interaction source verification failed",
            ));
        }
        if !numerator.is_empty() || !denominator.is_empty() {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "Eq private interaction ended with a partial SIMD page",
            ));
        }
        Ok(())
    });
    if let Some(error) = replay_error {
        return Err(error);
    }
    write_result?;
    let raw_column = raw.sealed_column(0)?;
    let claimed_sum = write_transaction_private_logup_prefix(
        &mut output,
        0,
        log_size,
        &raw_column,
        scratch.as_ref().join("eq-prefix"),
        budget.maximum_scratch_bytes - raw_bytes,
    )?;
    Ok((output.finish()?, claimed_sum))
}

pub fn write_interaction_trace(
    log_size: u32,
    lookup_data: LookupData,
    common_lookup_elements: &relations::CommonLookupElements,
) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, SecureField) {
    let mut logup_gen = unsafe { LogupTraceGenerator::uninitialized(log_size) };

    // Sum logup terms in pairs.
    let mut col_gen = logup_gen.new_col();
    (col_gen.par_iter_mut(), &lookup_data.in_0, &lookup_data.in_1).into_par_iter().for_each(
        |(writer, values0, values1)| {
            let denom0: PackedQM31 = common_lookup_elements.combine(values0);
            let denom1: PackedQM31 = common_lookup_elements.combine(values1);
            writer.write_frac(denom0 + denom1, denom0 * denom1);
        },
    );
    col_gen.finalize_col();

    let (trace, claimed_sum) = logup_gen.finalize_last();

    (trace, claimed_sum)
}

/// Replays the verified persistent Eq address columns after lookup challenges
/// are drawn. The result remains fail-closed: a late cache I/O, encoding or
/// digest failure drops the provisional interaction trace instead of exposing
/// it to the commitment path.
pub(crate) fn write_interaction_trace_from_persistent(
    log_size: u32,
    lookup_generator: PersistentLookupGenerator<'_, '_>,
    common_lookup_elements: &relations::CommonLookupElements,
) -> Result<
    (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, SecureField),
    PersistentPreprocessedCacheError,
> {
    if log_size != lookup_generator.log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent interaction log size does not match base trace",
        ));
    }
    let layout = persistent_eq_layout(lookup_generator.cache)?;
    if layout.log_size != log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent interaction log size does not match cache metadata",
        ));
    }

    let mut logup_gen = LogupTraceGenerator::new(log_size);
    let mut col_gen = logup_gen.new_col();
    let mut writers = col_gen.iter_mut();
    visit_persistent_eq_packed_rows(lookup_generator.cache, &layout, |_, addresses| {
        let input = persistent_eq_inputs(&addresses, &lookup_generator.context_values)?;
        let terms = persistent_eq_lookup_terms(&addresses, input);
        let writer = writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent interaction has too many rows",
        ))?;
        let denom0: PackedQM31 = common_lookup_elements.combine(&terms[0]);
        let denom1: PackedQM31 = common_lookup_elements.combine(&terms[1]);
        writer.write_frac(denom0 + denom1, denom0 * denom1);
        Ok(())
    })
    .map_err(collapse_persistent_eq_packed_rows_error)?;
    if writers.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Eq persistent interaction did not fill the expected lookup column",
        ));
    }
    drop(writers);
    col_gen.finalize_col();
    Ok(logup_gen.finalize_last())
}

#[cfg(test)]
mod input_extraction_tests {
    use std::path::Path;

    use circuit_common::preprocessed::{PersistentPreprocessedCircuit, PreprocessedCircuit};
    use circuits::context::{ChunkedValues, Context, VALUES_PER_CHUNK};
    use circuits::ops::{eq, guess};

    use super::*;
    use crate::witness::components::{blake_g_gate, m_31_to_u_32, triple_xor};

    fn page_equality_context() -> Context<QM31> {
        let mut context = Context::default();
        let value = guess(&mut context, QM31::from_u32_unchecked(17, 23, 29, 31));
        // Cross a SIMD row before padding, which exercises the persistent
        // reader's carry-over buffer without a QM31 permutation boundary.
        for _ in 0..(N_LANES + 1) {
            eq(&mut context, value, value);
        }
        context
    }

    fn persistent_eq_column_path(
        cache: &PersistentPreprocessedCircuit,
        id: &str,
    ) -> std::path::PathBuf {
        let index = cache
            .metadata()
            .columns
            .iter()
            .position(|column| column.id.id == id)
            .expect("persistent test cache contains the requested Eq column");
        cache.root().join(format!("column-{index:06}.bin"))
    }

    fn private_page_test_directory(label: &str) -> tempfile::TempDir {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("eq-private-page-tests");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new().prefix(label).tempdir_in(root).unwrap()
    }

    fn prepared_paged_interaction_fixture() -> (
        tempfile::TempDir,
        PersistentPreprocessedCircuit,
        Arc<TransactionPrivateInteractionStore>,
        ComponentLogSize,
        Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>,
        ClaimedSum,
    ) {
        let mut assignment = page_equality_context().finalize(false);
        assignment.validate_circuit();
        let cache_assignment = page_equality_context().finalize(false);
        cache_assignment.validate_circuit();
        let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let (_, log_size, lookup) =
            write_trace(assignment.values(), &preprocessed.preprocessed_trace);
        let elements = relations::CommonLookupElements::draw(
            &mut stwo::core::channel::Blake2sChannel::default(),
        );
        let (expected, claimed_sum) = write_interaction_trace(log_size, lookup, &elements);
        let directory = private_page_test_directory("interaction-pages-");
        let path = directory.path().join("static");
        let binding = b"circuit-prover/eq-paged-interaction/v1";
        let digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            cache_assignment,
            &path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let cache = PersistentPreprocessedCircuit::open_verified(&path, binding, &digest).unwrap();
        let (base, actual_log) = write_trace_pages_from_persistent_eq_addresses(
            assignment.values(),
            &cache,
            directory.path().join("base"),
            [0xa1; 32],
            transaction_private_logup_page_values(log_size).unwrap(),
        )
        .unwrap();
        assert_eq!(actual_log, log_size);
        drop(assignment);
        (directory, cache, Arc::new(base), log_size, expected, claimed_sum)
    }

    fn paged_interaction_budget(log_size: ComponentLogSize) -> TransactionPrivateLogupStoreBudget {
        let bytes = TransactionInteractionStoreLayout {
            row_count: 1 << log_size,
            column_count: 1,
            page_values: transaction_private_logup_page_values(log_size).unwrap(),
        }
        .encoded_size_bytes()
        .unwrap();
        TransactionPrivateLogupStoreBudget {
            maximum_final_bytes: bytes,
            maximum_scratch_bytes: bytes
                + transaction_private_logup_prefix_scratch_bytes(log_size).unwrap(),
        }
    }

    #[test]
    fn paged_eq_interaction_matches_resident_after_witness_release() {
        let (directory, cache, base, log_size, expected, expected_sum) =
            prepared_paged_interaction_fixture();
        let generator =
            PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xa1; 32]).unwrap();
        let elements = relations::CommonLookupElements::draw(
            &mut stwo::core::channel::Blake2sChannel::default(),
        );
        let (actual, actual_sum) = write_interaction_trace_pages(
            log_size,
            generator,
            &elements,
            directory.path().join("interaction"),
            directory.path().join("scratch"),
            transaction_private_logup_page_values(log_size).unwrap(),
            paged_interaction_budget(log_size),
        )
        .unwrap();
        assert_eq!(actual_sum, expected_sum);
        assert_eq!(actual.metadata().column_count, 1);
        for page in 0..actual.page_count(0).unwrap() {
            for (offset, value) in actual.read_page(0, page).unwrap().into_iter().enumerate() {
                let row = page * actual.metadata().page_values + offset;
                assert_eq!(
                    value.to_m31_array(),
                    std::array::from_fn(|coordinate| expected[coordinate].values.as_slice()[row])
                );
            }
        }
        actual.remove().unwrap();
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_eq_interaction_rejects_context_and_ssd_budget_mismatches() {
        let (directory, cache, base, log_size, _, _) = prepared_paged_interaction_fixture();
        assert!(matches!(
            PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xa2; 32]),
            Err(PersistentEqPageTraceError::Store(
                TransactionInteractionStoreError::ContextMismatch
            ))
        ));
        let elements = relations::CommonLookupElements::draw(
            &mut stwo::core::channel::Blake2sChannel::default(),
        );
        for scratch_too_small in [false, true] {
            let mut budget = paged_interaction_budget(log_size);
            if scratch_too_small {
                budget.maximum_scratch_bytes -= 1;
            } else {
                budget.maximum_final_bytes -= 1;
            }
            let destination = directory.path().join(format!("budget-{scratch_too_small}"));
            let generator =
                PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xa1; 32]).unwrap();
            assert!(matches!(
                write_interaction_trace_pages(
                    log_size,
                    generator,
                    &elements,
                    &destination,
                    directory.path().join("scratch"),
                    transaction_private_logup_page_values(log_size).unwrap(),
                    budget
                ),
                Err(PersistentEqPageTraceError::Store(
                    TransactionInteractionStoreError::InvalidLayout(_)
                ))
            ));
            assert!(!destination.exists());
        }
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_eq_interaction_rejects_base_or_late_static_corruption_without_publication() {
        for corrupt_static in [false, true] {
            let (directory, cache, base, log_size, _, _) = prepared_paged_interaction_fixture();
            let path = if corrupt_static {
                persistent_eq_column_path(&cache, "eq_in1_address")
            } else {
                directory.path().join("base").join("column-000000.bin")
            };
            let mut bytes = std::fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(path, bytes).unwrap();
            let generator =
                PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xa1; 32]).unwrap();
            let elements = relations::CommonLookupElements::draw(
                &mut stwo::core::channel::Blake2sChannel::default(),
            );
            let destination = directory.path().join("interaction");
            assert!(
                write_interaction_trace_pages(
                    log_size,
                    generator,
                    &elements,
                    &destination,
                    directory.path().join("scratch"),
                    transaction_private_logup_page_values(log_size).unwrap(),
                    paged_interaction_budget(log_size)
                )
                .is_err()
            );
            assert!(!destination.exists());
            let remaining: Vec<_> = std::fs::read_dir(directory.path().join("scratch"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(remaining.is_empty());
            Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
        }
    }

    fn blake_inputs<'a>(
        columns: &[Vec<u32>; 10],
        values: impl Into<ValuesView<'a>>,
    ) -> Vec<blake_g_gate::InputType> {
        blake_g_gate::extract_component_inputs(
            &columns[0],
            &columns[1],
            &columns[2],
            &columns[3],
            &columns[4],
            &columns[5],
            &columns[6],
            &columns[7],
            &columns[8],
            &columns[9],
            values,
        )
    }

    #[test]
    fn chunked_and_slice_inputs_match_for_all_gather_components() {
        let values: Vec<_> = (0..VALUES_PER_CHUNK + 2)
            .map(|i| {
                let i = u32::try_from(i).unwrap();
                QM31::from_u32_unchecked(i, i + 1, i + 2, i + 3)
            })
            .collect();
        let mut chunks = ChunkedValues::default();
        for &value in &values {
            chunks.push(value);
        }
        let boundaries = [0, VALUES_PER_CHUNK - 1, VALUES_PER_CHUNK, VALUES_PER_CHUNK + 1];
        let columns: [Vec<u32>; 10] = std::array::from_fn(|column| {
            (0..N_LANES)
                .map(|row| u32::try_from(boundaries[(row + column) % boundaries.len()]).unwrap())
                .collect()
        });
        assert_eq!(
            extract_component_inputs(&columns[0], &columns[0], &values),
            extract_component_inputs(&columns[0], &columns[0], &chunks)
        );
        assert_eq!(
            m_31_to_u_32::extract_component_inputs(&columns[0], &values),
            m_31_to_u_32::extract_component_inputs(&columns[0], &chunks)
        );
        assert_eq!(
            triple_xor::extract_component_inputs(
                &columns[0],
                &columns[1],
                &columns[2],
                &columns[3],
                &values,
            ),
            triple_xor::extract_component_inputs(
                &columns[0],
                &columns[1],
                &columns[2],
                &columns[3],
                &chunks,
            )
        );
        assert_eq!(blake_inputs(&columns, &values), blake_inputs(&columns, &chunks));

        let invalid = u32::try_from(values.len()).unwrap();
        assert!(
            std::panic::catch_unwind(|| extract_component_inputs(&[invalid], &[invalid], &chunks))
                .is_err()
        );
    }

    #[test]
    fn extracted_inputs_match_scalar_order_across_thread_counts() {
        let values: Vec<_> = (0..97u32)
            .map(|i| QM31::from_u32_unchecked(i * 257 + 1, i * 13 + 2, i + 3, i + 4))
            .collect();

        for n_rows in [0, 1, 17, 67] {
            let columns: [Vec<u32>; 10] = std::array::from_fn(|column| {
                (0..n_rows)
                    .map(|row| u32::try_from((row * 17 + column * 23) % values.len()).unwrap())
                    .collect()
            });
            let check = || {
                let read = |address: u32| values[usize::try_from(address).unwrap()].to_m31_array();
                let word = |address: u32| {
                    let limbs = read(address);
                    UInt32::from(limbs[0].0 | (limbs[1].0 << 16))
                };

                let expected_eq: Vec<_> = columns[0].iter().map(|&address| read(address)).collect();
                assert_eq!(
                    extract_component_inputs(&columns[0], &columns[0], &values),
                    expected_eq
                );

                let expected_u32: Vec<_> = columns[0]
                    .iter()
                    .map(|&address| {
                        let value = read(address)[0];
                        (value, UInt32::from(value.0))
                    })
                    .collect();
                assert_eq!(
                    m_31_to_u_32::extract_component_inputs(&columns[0], &values),
                    expected_u32
                );

                let expected_xor: Vec<triple_xor::InputType> = (0..n_rows)
                    .map(|row| std::array::from_fn(|column| word(columns[column][row])))
                    .collect();
                assert_eq!(
                    triple_xor::extract_component_inputs(
                        &columns[0],
                        &columns[1],
                        &columns[2],
                        &columns[3],
                        &values,
                    ),
                    expected_xor
                );

                let expected_blake: Vec<blake_g_gate::InputType> = (0..n_rows)
                    .map(|row| std::array::from_fn(|column| word(columns[column][row])))
                    .collect();
                assert_eq!(blake_inputs(&columns, &values), expected_blake);
            };

            #[cfg(not(target_arch = "wasm32"))]
            for threads in [1, 2] {
                let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
                pool.install(&check);
            }
            #[cfg(target_arch = "wasm32")]
            check();
        }
    }

    #[test]
    fn extraction_rejects_mismatched_lengths_and_out_of_bounds_addresses() {
        let values = [QM31::from_u32_unchecked(1, 2, 3, 4), QM31::from_u32_unchecked(5, 6, 7, 8)];
        assert!(std::panic::catch_unwind(|| extract_component_inputs(&[0], &[], &values)).is_err());

        for bad_column in 1..4 {
            let mut columns: [Vec<u32>; 4] = std::array::from_fn(|_| vec![0]);
            columns[bad_column].clear();
            assert!(
                std::panic::catch_unwind(|| {
                    triple_xor::extract_component_inputs(
                        &columns[0],
                        &columns[1],
                        &columns[2],
                        &columns[3],
                        &values,
                    )
                })
                .is_err()
            );
        }
        for bad_column in 1..10 {
            let mut columns: [Vec<u32>; 10] = std::array::from_fn(|_| vec![0]);
            columns[bad_column].clear();
            assert!(std::panic::catch_unwind(|| blake_inputs(&columns, &values)).is_err());
        }

        let invalid = u32::try_from(values.len()).unwrap();
        assert!(
            std::panic::catch_unwind(|| extract_component_inputs(&[invalid], &[invalid], &values))
                .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| m_31_to_u_32::extract_component_inputs(
                &[invalid],
                &values
            ))
            .is_err()
        );
        for bad_column in 0..4 {
            let mut columns: [Vec<u32>; 4] = std::array::from_fn(|_| vec![0]);
            columns[bad_column][0] = invalid;
            assert!(
                std::panic::catch_unwind(|| {
                    triple_xor::extract_component_inputs(
                        &columns[0],
                        &columns[1],
                        &columns[2],
                        &columns[3],
                        &values,
                    )
                })
                .is_err()
            );
        }
        for bad_column in 0..10 {
            let mut columns: [Vec<u32>; 10] = std::array::from_fn(|_| vec![0]);
            columns[bad_column][0] = invalid;
            assert!(std::panic::catch_unwind(|| blake_inputs(&columns, &values)).is_err());
        }

        #[cfg(debug_assertions)]
        assert!(
            std::panic::catch_unwind(|| extract_component_inputs(&[0], &[1], &values)).is_err()
        );
    }

    #[test]
    fn eq_rejects_invalid_second_address_even_when_first_is_valid() {
        let values = [QM31::from_u32_unchecked(1, 2, 3, 4)];
        assert!(
            std::panic::catch_unwind(|| extract_component_inputs(&[0], &[1], &values)).is_err()
        );
    }

    #[test]
    fn paged_persistent_eq_base_trace_matches_resident_rows_without_permutation() {
        let mut in_memory_assignment = page_equality_context().finalize(false);
        let persistent_assignment = page_equality_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut in_memory_assignment);
        let (expected_trace, expected_log_size, _) =
            write_trace(in_memory_assignment.values(), &in_memory.preprocessed_trace);
        let directory = private_page_test_directory("parity-");
        let cache_path = directory.path().join("eq-addresses");
        let binding = b"circuit-prover/eq-private-pages-parity/v1";
        let expected_digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            persistent_assignment,
            &cache_path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
                .unwrap();
        let private_destination = directory.path().join("private-pages");
        let context = [0x71; 32];
        let page_values = 7;
        let (store, actual_log_size) = write_trace_pages_from_persistent_eq_addresses(
            in_memory_assignment.values(),
            &persistent,
            &private_destination,
            context,
            page_values,
        )
        .unwrap();

        assert_eq!(actual_log_size, expected_log_size);
        assert_eq!(store.metadata().row_count, 1_usize << expected_log_size);
        assert_eq!(store.metadata().column_count, EQ_SECURE_TRACE_COLUMNS);
        assert_eq!(store.metadata().page_values, page_values);
        for row in 0..store.metadata().row_count {
            let page = store.read_page(0, row / page_values).unwrap();
            let expected = SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                expected_trace.row_at(row)[coordinate]
            }));
            assert_eq!(page[row % page_values], expected, "row {row}");
        }

        let content_digest = store.metadata().content_digest;
        assert!(matches!(
            TransactionPrivateInteractionStore::open_verified(
                &private_destination,
                [0x72; 32],
                content_digest,
            ),
            Err(TransactionInteractionStoreError::ContextMismatch)
        ));

        let column = private_destination.join("column-000000.bin");
        let mut bytes = std::fs::read(&column).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&column, bytes).unwrap();
        let last_page = store.page_count(0).unwrap() - 1;
        assert!(matches!(
            store.read_page(0, last_page),
            Err(TransactionInteractionStoreError::IntegrityMismatch { .. })
        ));
        store.remove().unwrap();
        assert!(!private_destination.exists());
    }

    #[test]
    fn paged_persistent_eq_source_corruption_never_publishes_private_pages() {
        let layout_assignment = page_equality_context().finalize(false);
        let persistent_assignment = page_equality_context().finalize(false);
        layout_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let directory = private_page_test_directory("late-source-failure-");
        let cache_path = directory.path().join("eq-addresses");
        let binding = b"circuit-prover/eq-private-pages-integrity/v1";
        let expected_digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            persistent_assignment,
            &cache_path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
                .unwrap();

        let source = persistent_eq_column_path(&persistent, "eq_in1_address");
        let mut bytes = std::fs::read(&source).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&source, bytes).unwrap();

        let private_destination = directory.path().join("private-pages");
        let result = write_trace_pages_from_persistent_eq_addresses(
            layout_assignment.values(),
            &persistent,
            &private_destination,
            [0x81; 32],
            7,
        );
        assert!(matches!(result, Err(PersistentEqPageTraceError::Cache(_))));
        assert!(!private_destination.exists());
    }

    #[test]
    fn persistent_eq_addresses_match_in_memory_trace_and_lookup_sum() {
        fn equality_context() -> Context<QM31> {
            let mut context = Context::default();
            let value = guess(&mut context, QM31::from_u32_unchecked(17, 23, 29, 31));
            // Deliberately cross a SIMD row before padding so the persistent
            // segmented source exercises its carry-over buffer.
            for _ in 0..(N_LANES + 1) {
                eq(&mut context, value, value);
            }
            context
        }

        let mut in_memory_assignment = equality_context().finalize(false);
        let persistent_assignment = equality_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut in_memory_assignment);
        let (expected_trace, expected_log_size, expected_lookup_data) =
            write_trace(in_memory_assignment.values(), &in_memory.preprocessed_trace);

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("eq-addresses");
        let binding = b"circuit-prover/eq-persistent-stream-parity/v1";
        let expected_digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            persistent_assignment,
            &cache_path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
                .unwrap();
        let (actual_trace, actual_log_size, actual_lookup) =
            write_trace_from_persistent_eq_addresses(in_memory_assignment.values(), &persistent)
                .unwrap();

        assert_eq!(actual_log_size, expected_log_size);
        for row in 0..(1usize << expected_log_size) {
            assert_eq!(actual_trace.row_at(row), expected_trace.row_at(row));
        }
        let lookup_elements = relations::CommonLookupElements::dummy();
        let (expected_interaction, expected_sum) =
            write_interaction_trace(expected_log_size, expected_lookup_data, &lookup_elements);
        let (actual_interaction, actual_sum) = write_interaction_trace_from_persistent(
            actual_log_size,
            actual_lookup,
            &lookup_elements,
        )
        .unwrap();
        assert_eq!(actual_sum, expected_sum);
        assert_eq!(actual_interaction.len(), expected_interaction.len());
        for (actual, expected) in actual_interaction.iter().zip(&expected_interaction) {
            assert_eq!(actual.domain, expected.domain);
            assert_eq!(actual.values.as_slice(), expected.values.as_slice());
        }
    }

    #[test]
    fn persistent_eq_interaction_rejects_a_late_address_corruption() {
        fn equality_context() -> Context<QM31> {
            let mut context = Context::default();
            let value = guess(&mut context, QM31::from_u32_unchecked(17, 23, 29, 31));
            for _ in 0..(N_LANES + 1) {
                eq(&mut context, value, value);
            }
            context
        }

        let in_memory_assignment = equality_context().finalize(false);
        let persistent_assignment = equality_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("eq-addresses");
        let binding = b"circuit-prover/eq-persistent-late-integrity/v1";
        let expected_digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            persistent_assignment,
            &cache_path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
                .unwrap();
        let (_, log_size, lookup) =
            write_trace_from_persistent_eq_addresses(in_memory_assignment.values(), &persistent)
                .unwrap();

        let column_path = |id: &str| {
            let index =
                persistent.metadata().columns.iter().position(|column| column.id.id == id).unwrap();
            persistent.root().join(format!("column-{index:06}.bin"))
        };
        const RAW_VALUE_OFFSET: usize = 1 + std::mem::size_of::<u64>();
        let left = column_path("eq_in0_address");
        let right = column_path("eq_in1_address");
        let mut left_bytes = std::fs::read(&left).unwrap();
        let mut right_bytes = std::fs::read(&right).unwrap();
        let original = u32::from_le_bytes(
            left_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4].try_into().unwrap(),
        );
        let replacement: u32 = if original == 0 { 1 } else { 0 };
        left_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4]
            .copy_from_slice(&replacement.to_le_bytes());
        right_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4]
            .copy_from_slice(&replacement.to_le_bytes());
        std::fs::write(left, left_bytes).unwrap();
        std::fs::write(right, right_bytes).unwrap();

        let lookup_elements = relations::CommonLookupElements::dummy();
        assert!(matches!(
            write_interaction_trace_from_persistent(log_size, lookup, &lookup_elements),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn persistent_eq_address_corruption_drops_the_provisional_trace() {
        fn equality_context() -> Context<QM31> {
            let mut context = Context::default();
            let value = guess(&mut context, QM31::from_u32_unchecked(17, 23, 29, 31));
            for _ in 0..(N_LANES + 1) {
                eq(&mut context, value, value);
            }
            context
        }
        let in_memory_assignment = equality_context().finalize(false);
        let persistent_assignment = equality_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        assert!(in_memory_assignment.values().len() > 1);

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("eq-addresses");
        let binding = b"circuit-prover/eq-persistent-stream-integrity/v1";
        let expected_digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            persistent_assignment,
            &cache_path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let persistent =
            PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
                .unwrap();
        let address_column_index = |id: &str| {
            persistent.metadata().columns.iter().position(|column| column.id.id == id).unwrap()
        };
        let left = persistent
            .root()
            .join(format!("column-{:06}.bin", address_column_index("eq_in0_address")));
        let right = persistent
            .root()
            .join(format!("column-{:06}.bin", address_column_index("eq_in1_address")));

        // Eq's non-padding rows are written as the first raw segment. Change
        // both sides to the same other in-bounds canonical address: the
        // streamed rows stay semantically usable until the final member
        // digest rejects the tampered payload.
        const RAW_VALUE_OFFSET: usize = 1 + std::mem::size_of::<u64>();
        let mut left_bytes = std::fs::read(&left).unwrap();
        let mut right_bytes = std::fs::read(&right).unwrap();
        assert_eq!(left_bytes[0], 1);
        assert_eq!(right_bytes[0], 1);
        let original = u32::from_le_bytes(
            left_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4].try_into().unwrap(),
        );
        let replacement: u32 = if original == 0 { 1 } else { 0 };
        left_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4]
            .copy_from_slice(&replacement.to_le_bytes());
        right_bytes[RAW_VALUE_OFFSET..RAW_VALUE_OFFSET + 4]
            .copy_from_slice(&replacement.to_le_bytes());
        std::fs::write(left, left_bytes).unwrap();
        std::fs::write(right, right_bytes).unwrap();

        assert!(matches!(
            write_trace_from_persistent_eq_addresses(in_memory_assignment.values(), &persistent),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }
}
