#![allow(unused_parens)]
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit,
    PersistentPreprocessedGroupVisitError,
};
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::qm31::QM31;
use stwo_cairo_common::prover_types::simd::EqExtend;
use stwo_constraint_framework::{
    TransactionInteractionStoreContext, TransactionInteractionStoreError,
    TransactionInteractionStoreLayout, TransactionPrivateInteractionStore,
    TransactionPrivateInteractionStoreWriter, TransactionPrivateLogupStoreBudget,
    accumulate_transaction_private_logup_page, transaction_private_logup_page_values,
    transaction_private_logup_prefix_scratch_bytes, write_transaction_private_logup_prefix,
};

use crate::circuit_air::components::m_31_to_u_32::{Claim, InteractionClaim, N_TRACE_COLUMNS};
use crate::witness::components::prelude::*;
use crate::witness::components::range_check_16;

pub type InputType = (M31, UInt32);
pub type PackedInputType = (PackedM31, PackedUInt32);

const PERSISTENT_M31_TO_U32_COLUMN_NAMES: [&str; 3] =
    ["m31_to_u32_input_addr", "m31_to_u32_output_addr", "m31_to_u32_multiplicity"];

#[derive(Debug)]
pub(crate) enum PersistentM31ToU32PageTraceError {
    Cache(PersistentPreprocessedCacheError),
    Store(TransactionInteractionStoreError),
}

impl fmt::Display for PersistentM31ToU32PageTraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Store(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PersistentM31ToU32PageTraceError {}
impl From<PersistentPreprocessedCacheError> for PersistentM31ToU32PageTraceError {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}
impl From<TransactionInteractionStoreError> for PersistentM31ToU32PageTraceError {
    fn from(error: TransactionInteractionStoreError) -> Self {
        Self::Store(error)
    }
}

enum PersistentM31ToU32PackedRowsError<E> {
    Cache(PersistentPreprocessedCacheError),
    Visitor(E),
}

struct PersistentM31ToU32Layout {
    log_size: u32,
    n_rows: usize,
    columns: [PreProcessedColumnId; 3],
}

fn persistent_m31_to_u32_layout(
    cache: &PersistentPreprocessedCircuit,
) -> Result<PersistentM31ToU32Layout, PersistentPreprocessedCacheError> {
    let columns =
        PERSISTENT_M31_TO_U32_COLUMN_NAMES.map(|id| PreProcessedColumnId { id: id.to_owned() });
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
    let n_rows = column_len(&columns[0])?;
    if n_rows == 0 || n_rows < N_LANES || !n_rows.is_power_of_two() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent columns have an invalid logical length",
        ));
    }
    for id in &columns[1..] {
        if column_len(id)? != n_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "M31-to-u32 persistent columns have different logical lengths",
            ));
        }
    }
    Ok(PersistentM31ToU32Layout { log_size: n_rows.ilog2(), n_rows, columns })
}

/// Reads the static M31-to-u32 columns in canonical lockstep. Values exposed
/// to the visitor remain provisional until all source payloads validate.
fn visit_persistent_m31_to_u32_packed_rows(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentM31ToU32Layout,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; 3]) -> Result<(), PersistentPreprocessedCacheError>,
) -> Result<(), PersistentPreprocessedCacheError> {
    try_visit_persistent_m31_to_u32_packed_rows(cache, layout, &mut visit).map_err(|error| {
        match error {
            PersistentM31ToU32PackedRowsError::Cache(error)
            | PersistentM31ToU32PackedRowsError::Visitor(error) => error,
        }
    })
}

fn try_visit_persistent_m31_to_u32_packed_rows<E>(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentM31ToU32Layout,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; 3]) -> Result<(), E>,
) -> Result<(), PersistentM31ToU32PackedRowsError<E>> {
    let mut expected_offset = 0;
    let mut pending = [[0_u32; N_LANES]; 3];
    let mut pending_len = 0;
    let mut packed_row = 0;
    cache
        .try_visit_verified_segmented_m31_group(layout.columns.each_ref(), |offset, columns| {
            if offset != expected_offset {
                return Err(PersistentM31ToU32PackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "M31-to-u32 persistent stream has a gap or overlap",
                    ),
                ));
            }
            if columns.iter().any(|column| column.len() != columns[0].len()) {
                return Err(PersistentM31ToU32PackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "M31-to-u32 persistent stream has different segment lengths",
                    ),
                ));
            }
            for row in 0..columns[0].len() {
                for column in 0..columns.len() {
                    pending[column][pending_len] = columns[column][row];
                }
                pending_len += 1;
                if pending_len != N_LANES {
                    continue;
                }
                visit(packed_row, pending).map_err(PersistentM31ToU32PackedRowsError::Visitor)?;
                packed_row += 1;
                pending_len = 0;
            }
            expected_offset = expected_offset.checked_add(columns[0].len()).ok_or(
                PersistentM31ToU32PackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "M31-to-u32 persistent stream length overflows",
                    ),
                ),
            )?;
            Ok(())
        })
        .map_err(|error| match error {
            PersistentPreprocessedGroupVisitError::Cache(error) => {
                PersistentM31ToU32PackedRowsError::Cache(error)
            }
            PersistentPreprocessedGroupVisitError::Visitor(error) => error,
        })?;
    if expected_offset != layout.n_rows || pending_len != 0 || packed_row != layout.n_rows / N_LANES
    {
        return Err(PersistentM31ToU32PackedRowsError::Cache(
            PersistentPreprocessedCacheError::InvalidFormat(
                "M31-to-u32 persistent stream did not fill the expected trace shape",
            ),
        ));
    }
    Ok(())
}

fn persistent_m31_to_u32_input(
    addresses: &[[u32; N_LANES]; 3],
    context_values: &ValuesView<'_>,
) -> Result<PackedInputType, PersistentPreprocessedCacheError> {
    for &address in addresses[..2].iter().flatten() {
        if address_index(address) >= context_values.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "M31-to-u32 persistent address stream contains an out-of-bounds address",
            ));
        }
    }
    let input = PackedM31::from_array(std::array::from_fn(|lane| {
        context_values[address_index(addresses[0][lane])].to_m31_array()[0]
    }));
    let input_u32 = PackedUInt32::from_limbs(std::array::from_fn(|limb| {
        PackedM31::from_array(std::array::from_fn(|lane| {
            let value = context_values[address_index(addresses[0][lane])].to_m31_array()[0].0;
            M31::from((value >> (16 * limb)) & 0xffff)
        }))
    }));
    Ok((input, input_u32))
}

fn persistent_m31_to_u32_lookup_terms(
    addresses: &[[u32; N_LANES]; 3],
    input: PackedInputType,
) -> ([[PackedM31; 2]; 3], [PackedM31; 3], [PackedM31; 4], PackedM31) {
    let range_relation = PackedM31::broadcast(M31::from(1008385708));
    let gate_relation = PackedM31::broadcast(M31::from(378353459));
    let low = input.1.low().as_m31();
    let high = input.1.high().as_m31();
    (
        [
            [range_relation, low],
            [range_relation, high],
            [range_relation, PackedM31::broadcast(M31::from(32767)) - high],
        ],
        [gate_relation, PackedM31::from_array(addresses[0].map(M31::from)), input.0],
        [gate_relation, PackedM31::from_array(addresses[1].map(M31::from)), low, high],
        PackedM31::from_array(addresses[2].map(M31::from)),
    )
}

/// Retrieves the component's inputs from the context values, using the addresses provided in the
/// preprocessed trace.
pub fn extract_component_inputs<'a>(
    input_addr_col: &[u32],
    context_values: impl Into<ValuesView<'a>>,
) -> Vec<InputType> {
    let context_values = context_values.into();
    input_addr_col
        .par_iter()
        .map(|&input_addr| {
            let m31_input = context_values[address_index(input_addr)].to_m31_array()[0];
            (m31_input, UInt32::from(m31_input.0))
        })
        .collect()
}

pub fn write_trace<'a>(
    context_values: impl Into<ValuesView<'a>>,
    preprocessed_trace: &PreProcessedTrace,
    range_check_16_state: &range_check_16::ClaimGenerator,
) -> (ComponentTrace<N_TRACE_COLUMNS>, Claim, InteractionClaimGenerator) {
    let input_addr_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "m31_to_u32_input_addr".to_owned() });
    let output_addr_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "m31_to_u32_output_addr".to_owned() });
    let multiplicity_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "m31_to_u32_multiplicity".to_owned() });

    let inputs = extract_component_inputs(input_addr_col, context_values);

    let n_rows = inputs.len();
    assert_ne!(n_rows, 0);
    let size = std::cmp::max(n_rows.next_power_of_two(), N_LANES);
    let log_size = size.ilog2();

    let packed_inputs = pack_values(&inputs);

    let preprocessed_columns = [input_addr_col, output_addr_col, multiplicity_col]
        .into_iter()
        .map(|col| Col::<SimdBackend, M31>::from_iter(col.iter().map(|&x| M31::from(x))).data)
        .collect_vec();

    let (trace, lookup_data, sub_component_inputs) =
        write_trace_simd(packed_inputs, preprocessed_columns);
    for inputs in sub_component_inputs.range_check_16 {
        range_check_16_state.add_packed_inputs(&inputs, 0);
    }

    (trace, Claim { log_size }, InteractionClaimGenerator { log_size, lookup_data })
}

/// Builds the M31-to-u32 base trace from verified cache pages without
/// materializing the three static source columns or the deferred lookup rows.
pub(crate) fn write_trace_from_persistent_columns<'a, 'cache>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &'cache PersistentPreprocessedCircuit,
    range_check_16_state: &range_check_16::ClaimGenerator,
) -> Result<
    (ComponentTrace<N_TRACE_COLUMNS>, Claim, PersistentInteractionClaimGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
> {
    let layout = persistent_m31_to_u32_layout(cache)?;
    let context_values = context_values.into();
    let mut trace = ComponentTrace::<N_TRACE_COLUMNS>::zeroed(layout.log_size);
    let mut trace_rows = trace.iter_mut();
    visit_persistent_m31_to_u32_packed_rows(cache, &layout, |_, addresses| {
        let input = persistent_m31_to_u32_input(&addresses, &context_values)?;
        let row = trace_rows.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent stream has too many packed rows",
        ))?;
        let low = input.1.low().as_m31();
        let high = input.1.high().as_m31();
        *row[0] = input.0;
        *row[1] = low;
        *row[2] = high;
        *row[3] = (PackedM31::broadcast(M31::from(0)).eq(input.0).as_m31() + input.0).inverse();
        range_check_16_state.add_packed_inputs(
            &[[low], [high], [PackedM31::broadcast(M31::from(32767)) - high]],
            0,
        );
        Ok(())
    })?;
    if trace_rows.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent stream did not fill the expected trace",
        ));
    }
    Ok((
        trace,
        Claim { log_size: layout.log_size },
        PersistentInteractionClaimGenerator { context_values, cache, log_size: layout.log_size },
    ))
}

/// Emits the unchanged four base columns into one private secure-field page stream.
pub(crate) fn write_trace_pages_from_persistent_columns(
    context_values: ValuesView<'_>,
    cache: &PersistentPreprocessedCircuit,
    range_check_16_state: &range_check_16::ClaimGenerator,
    destination: impl AsRef<Path>,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
) -> Result<(TransactionPrivateInteractionStore, Claim), PersistentM31ToU32PageTraceError> {
    let layout = persistent_m31_to_u32_layout(cache)?;
    if page_values != transaction_private_logup_page_values(layout.log_size)? {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "M31-to-u32 base page size differs from the backend inversion page",
        )
        .into());
    }
    let mut store = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        nonsecret_context,
        TransactionInteractionStoreLayout {
            row_count: layout.n_rows,
            column_count: 1,
            page_values,
        },
    )?;
    let mut page = Vec::with_capacity(page_values);
    let mut source_error = None;
    let result = store.write_column(0, |writer| {
        let result = try_visit_persistent_m31_to_u32_packed_rows(
            cache,
            &layout,
            |_, addresses| -> Result<(), PersistentM31ToU32PageTraceError> {
                let input = persistent_m31_to_u32_input(&addresses, &context_values)?;
                let low = input.1.low().as_m31();
                let high = input.1.high().as_m31();
                let inv =
                    (PackedM31::broadcast(M31::zero()).eq(input.0).as_m31() + input.0).inverse();
                let coordinates = [input.0, low, high, inv].map(|value| value.to_array());
                range_check_16_state.add_packed_inputs(
                    &[[low], [high], [PackedM31::broadcast(M31::from(32767)) - high]],
                    0,
                );
                for lane in 0..N_LANES {
                    page.push(SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                        coordinates[coordinate][lane]
                    })));
                    if page.len() == page_values {
                        writer.write_page(&page)?;
                        page.clear();
                    }
                }
                Ok(())
            },
        );
        if let Err(error) = result {
            source_error = Some(match error {
                PersistentM31ToU32PackedRowsError::Cache(error) => {
                    PersistentM31ToU32PageTraceError::Cache(error)
                }
                PersistentM31ToU32PackedRowsError::Visitor(error) => error,
            });
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "M31-to-u32 private base source failed verification",
            ));
        }
        if !page.is_empty() {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "M31-to-u32 base ended with a partial SIMD page",
            ));
        }
        Ok(())
    });
    if let Some(error) = source_error {
        return Err(error);
    }
    result?;
    Ok((store.finish()?, Claim { log_size: layout.log_size }))
}

pub(crate) struct PagedLookupGenerator<'cache> {
    cache: &'cache PersistentPreprocessedCircuit,
    base: Arc<TransactionPrivateInteractionStore>,
    log_size: u32,
    nonsecret_context: TransactionInteractionStoreContext,
}

impl<'cache> PagedLookupGenerator<'cache> {
    pub(crate) fn base_store(&self) -> Arc<TransactionPrivateInteractionStore> {
        Arc::clone(&self.base)
    }

    pub(crate) fn new(
        cache: &'cache PersistentPreprocessedCircuit,
        base: Arc<TransactionPrivateInteractionStore>,
        log_size: u32,
        nonsecret_context: TransactionInteractionStoreContext,
    ) -> Result<Self, PersistentM31ToU32PageTraceError> {
        let layout = persistent_m31_to_u32_layout(cache)?;
        if layout.log_size != log_size
            || base.metadata().row_count != layout.n_rows
            || base.metadata().column_count != 1
            || base.metadata().page_values != transaction_private_logup_page_values(log_size)?
        {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "M31-to-u32 lookup base differs from its cache and SIMD page layout",
            )
            .into());
        }
        if !base.is_bound_to_context(nonsecret_context) {
            return Err(TransactionInteractionStoreError::ContextMismatch.into());
        }
        Ok(Self { cache, base, log_size, nonsecret_context })
    }
}

/// Keeps the existing LogUp column order and inversion boundaries; only the last column is
/// prefixed.
pub(crate) fn write_interaction_trace_pages(
    log_size: u32,
    generator: PagedLookupGenerator<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
    destination: impl AsRef<Path>,
    scratch: impl AsRef<Path>,
    page_values: usize,
    budget: TransactionPrivateLogupStoreBudget,
) -> Result<(TransactionPrivateInteractionStore, ClaimedSum), PersistentM31ToU32PageTraceError> {
    let layout = persistent_m31_to_u32_layout(generator.cache)?;
    if generator.log_size != log_size
        || layout.log_size != log_size
        || page_values != transaction_private_logup_page_values(log_size)?
    {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "M31-to-u32 interaction layout differs from its base trace",
        )
        .into());
    }
    let raw_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: 1,
        page_values,
    };
    let output_layout = TransactionInteractionStoreLayout { column_count: 3, ..raw_layout };
    let raw_bytes = raw_layout.encoded_size_bytes()?;
    let prefix_bytes = transaction_private_logup_prefix_scratch_bytes(log_size)?;
    if raw_bytes.checked_add(prefix_bytes).is_none_or(|bytes| bytes > budget.maximum_scratch_bytes)
        || output_layout.encoded_size_bytes()? > budget.maximum_final_bytes
    {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "M31-to-u32 interaction exceeds its explicit SSD budget",
        )
        .into());
    }
    let mut output = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        generator.nonsecret_context,
        output_layout,
    )?;
    let mut raw = TransactionPrivateInteractionStoreWriter::begin_for_same_context(
        scratch.as_ref().join("m31-raw"),
        &output,
        raw_layout,
    )?;
    let mut numerator: [Vec<PackedQM31>; 3] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut denominator: [Vec<PackedQM31>; 3] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut base_page = Vec::new();
    let mut replay_error = None;
    let write_result = output.write_column_group::<2>(|writers| {
        raw.write_column(0, |raw_writer| {
            let result = try_visit_persistent_m31_to_u32_packed_rows(
                generator.cache,
                &layout,
                |packed_row, addresses| -> Result<(), PersistentM31ToU32PageTraceError> {
                    let row = packed_row * N_LANES;
                    let offset = row % page_values;
                    if offset == 0 {
                        base_page = generator.base.read_page(0, row / page_values)?;
                        if base_page.len() != page_values {
                            return Err(TransactionInteractionStoreError::InvalidFormat(
                                "M31-to-u32 private base page has the wrong size",
                            )
                            .into());
                        }
                    }
                    let coordinates = PackedQM31::from_array(
                        base_page[offset..offset + N_LANES]
                            .try_into()
                            .expect("M31-to-u32 SIMD base page alignment"),
                    )
                    .into_packed_m31s();
                    let input = (
                        coordinates[0],
                        PackedUInt32::from_limbs([coordinates[1], coordinates[2]]),
                    );
                    let (ranges, gate0, gate1, multiplicity) =
                        persistent_m31_to_u32_lookup_terms(&addresses, input);
                    let d0: PackedQM31 = common_lookup_elements.combine(&ranges[0]);
                    let d1: PackedQM31 = common_lookup_elements.combine(&ranges[1]);
                    numerator[0].push(d0 + d1);
                    denominator[0].push(d0 * d1);
                    let d0: PackedQM31 = common_lookup_elements.combine(&ranges[2]);
                    let d1: PackedQM31 = common_lookup_elements.combine(&gate0);
                    numerator[1].push(d0 + d1);
                    denominator[1].push(d0 * d1);
                    numerator[2].push(-PackedQM31::one() * multiplicity);
                    denominator[2].push(common_lookup_elements.combine(&gate1));
                    if offset + N_LANES == page_values {
                        let first = accumulate_transaction_private_logup_page(
                            log_size,
                            row + N_LANES - page_values,
                            &numerator[0],
                            &denominator[0],
                            None,
                        )?;
                        let second = accumulate_transaction_private_logup_page(
                            log_size,
                            row + N_LANES - page_values,
                            &numerator[1],
                            &denominator[1],
                            Some(&first),
                        )?;
                        let last = accumulate_transaction_private_logup_page(
                            log_size,
                            row + N_LANES - page_values,
                            &numerator[2],
                            &denominator[2],
                            Some(&second),
                        )?;
                        writers[0].write_page(&first)?;
                        writers[1].write_page(&second)?;
                        raw_writer.write_page(&last)?;
                        for values in numerator.iter_mut().chain(denominator.iter_mut()) {
                            values.clear();
                        }
                    }
                    Ok(())
                },
            );
            if let Err(error) = result {
                replay_error = Some(match error {
                    PersistentM31ToU32PackedRowsError::Cache(error) => {
                        PersistentM31ToU32PageTraceError::Cache(error)
                    }
                    PersistentM31ToU32PackedRowsError::Visitor(error) => error,
                });
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "M31-to-u32 interaction source verification failed",
                ));
            }
            if numerator.iter().chain(&denominator).any(|values| !values.is_empty()) {
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "M31-to-u32 interaction ended with a partial SIMD page",
                ));
            }
            Ok(())
        })
    });
    if let Some(error) = replay_error {
        return Err(error);
    }
    write_result?;
    let raw_column = raw.sealed_column(0)?;
    let claimed_sum = write_transaction_private_logup_prefix(
        &mut output,
        2,
        log_size,
        &raw_column,
        scratch.as_ref().join("m31-prefix"),
        budget.maximum_scratch_bytes - raw_bytes,
    )?;
    Ok((output.finish()?, claimed_sum))
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct SubComponentInputs {
    range_check_16: [Vec<range_check_16::PackedInputType>; 3],
}

#[allow(clippy::useless_conversion)]
#[allow(unused_variables)]
#[allow(clippy::double_parens)]
#[allow(non_snake_case)]
fn write_trace_simd(
    inputs: Vec<PackedInputType>,
    preprocessed_columns: Vec<Vec<PackedM31>>,
) -> (ComponentTrace<N_TRACE_COLUMNS>, LookupData, SubComponentInputs) {
    let log_n_packed_rows = inputs.len().ilog2();
    let log_size = log_n_packed_rows + LOG_N_LANES;
    let (mut trace, mut lookup_data, mut sub_component_inputs) = unsafe {
        (
            ComponentTrace::<N_TRACE_COLUMNS>::uninitialized(log_size),
            LookupData::uninitialized(log_n_packed_rows),
            SubComponentInputs::uninitialized(log_n_packed_rows),
        )
    };

    let M31_0 = PackedM31::broadcast(M31::from(0));
    let M31_1 = PackedM31::broadcast(M31::from(1));
    let M31_1008385708 = PackedM31::broadcast(M31::from(1008385708));
    let M31_32767 = PackedM31::broadcast(M31::from(32767));
    let M31_378353459 = PackedM31::broadcast(M31::from(378353459));
    let [m31_to_u32_input_addr, m31_to_u32_output_addr, m31_to_u32_multiplicity]: [Vec<PackedM31>;
        3] = preprocessed_columns.try_into().unwrap();

    (
        trace.par_iter_mut(),
        lookup_data.par_iter_mut(),
        sub_component_inputs.par_iter_mut(),
        inputs.into_par_iter(),
    )
        .into_par_iter()
        .enumerate()
        .for_each(
            |(row_index, (row, lookup_data, sub_component_inputs, m_31_to_u_32_input))| {
                let m31_to_u32_input_addr = m31_to_u32_input_addr[row_index];
                let m31_to_u32_output_addr = m31_to_u32_output_addr[row_index];
                let m31_to_u32_multiplicity = m31_to_u32_multiplicity[row_index];
                let input_m31_col0 = m_31_to_u_32_input.0;
                *row[0] = input_m31_col0;
                let input_u32_limb_0_col1 = m_31_to_u_32_input.1.low().as_m31();
                *row[1] = input_u32_limb_0_col1;
                let input_u32_limb_1_col2 = m_31_to_u_32_input.1.high().as_m31();
                *row[2] = input_u32_limb_1_col2;
                *sub_component_inputs.range_check_16[0] = [input_u32_limb_0_col1];
                *lookup_data.range_check_16_0 = [M31_1008385708, input_u32_limb_0_col1];
                *sub_component_inputs.range_check_16[1] = [input_u32_limb_1_col2];
                *lookup_data.range_check_16_1 = [M31_1008385708, input_u32_limb_1_col2];
                *sub_component_inputs.range_check_16[2] = [((M31_32767) - (input_u32_limb_1_col2))];
                *lookup_data.range_check_16_2 =
                    [M31_1008385708, ((M31_32767) - (input_u32_limb_1_col2))];
                let input_is_zero_tmp_c1f7a_0 = M31_0.eq(input_m31_col0);
                let inv_or_one_col3 =
                    ((input_is_zero_tmp_c1f7a_0.as_m31()) + (input_m31_col0)).inverse();
                *row[3] = inv_or_one_col3;
                *lookup_data.gate_0 = [M31_378353459, m31_to_u32_input_addr, input_m31_col0];
                *lookup_data.gate_1 = [
                    M31_378353459,
                    m31_to_u32_output_addr,
                    input_u32_limb_0_col1,
                    input_u32_limb_1_col2,
                ];
                *lookup_data.mults_0 = m31_to_u32_multiplicity;
            },
        );

    (trace, lookup_data, sub_component_inputs)
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct LookupData {
    gate_0: Vec<[PackedM31; 3]>,
    gate_1: Vec<[PackedM31; 4]>,
    range_check_16_0: Vec<[PackedM31; 2]>,
    range_check_16_1: Vec<[PackedM31; 2]>,
    range_check_16_2: Vec<[PackedM31; 2]>,
    mults_0: Vec<PackedM31>,
}

/// Retains only the witness view and verified immutable static source until
/// the Fiat-Shamir lookup challenges are available.
pub(crate) struct PersistentInteractionClaimGenerator<'a, 'cache> {
    context_values: ValuesView<'a>,
    cache: &'cache PersistentPreprocessedCircuit,
    log_size: u32,
}

pub struct InteractionClaimGenerator {
    log_size: u32,
    lookup_data: LookupData,
}
impl InteractionClaimGenerator {
    pub fn write_interaction_trace(
        self,
        _common_lookup_elements: &relations::CommonLookupElements,
    ) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, InteractionClaim) {
        if self.log_size == 0 {
            return (vec![], InteractionClaim { claimed_sum: QM31::zero() });
        }
        let common_lookup_elements = _common_lookup_elements;
        let mut logup_gen = unsafe { LogupTraceGenerator::uninitialized(self.log_size) };

        // Sum logup terms in pairs.
        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.range_check_16_0,
            &self.lookup_data.range_check_16_1,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &self.lookup_data.range_check_16_2, &self.lookup_data.gate_0)
            .into_par_iter()
            .for_each(|(writer, values0, gate_values)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(gate_values);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        // Sum last logup term.
        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &self.lookup_data.gate_1, &self.lookup_data.mults_0)
            .into_par_iter()
            .for_each(|(writer, values, &mults_0)| {
                let denom = common_lookup_elements.combine(values);
                writer.write_frac(-PackedQM31::one() * mults_0, denom);
            });
        col_gen.finalize_col();

        let (trace, claimed_sum) = logup_gen.finalize_last();

        (trace, InteractionClaim { claimed_sum })
    }
}

/// Replays the public M31-to-u32 source after lookup challenges are drawn.
/// Each completed cache scan is provisional until its payload verification
/// succeeds, so a late cache error cannot enter an interaction commitment.
pub(crate) fn write_interaction_trace_from_persistent(
    log_size: u32,
    lookup_generator: PersistentInteractionClaimGenerator<'_, '_>,
    common_lookup_elements: &relations::CommonLookupElements,
) -> Result<
    (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, InteractionClaim),
    PersistentPreprocessedCacheError,
> {
    if log_size != lookup_generator.log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction log size does not match base trace",
        ));
    }
    let layout = persistent_m31_to_u32_layout(lookup_generator.cache)?;
    if layout.log_size != log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction log size does not match cache metadata",
        ));
    }

    let mut logup_gen = LogupTraceGenerator::new(log_size);

    let mut col_gen = logup_gen.new_col();
    let mut writers = col_gen.iter_mut();
    visit_persistent_m31_to_u32_packed_rows(lookup_generator.cache, &layout, |_, addresses| {
        let input = persistent_m31_to_u32_input(&addresses, &lookup_generator.context_values)?;
        let (ranges, _, _, _) = persistent_m31_to_u32_lookup_terms(&addresses, input);
        let writer = writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction has too many rows",
        ))?;
        let denom0: PackedQM31 = common_lookup_elements.combine(&ranges[0]);
        let denom1: PackedQM31 = common_lookup_elements.combine(&ranges[1]);
        writer.write_frac(denom0 + denom1, denom0 * denom1);
        Ok(())
    })?;
    if writers.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction did not fill its first lookup column",
        ));
    }
    drop(writers);
    col_gen.finalize_col();

    let mut col_gen = logup_gen.new_col();
    let mut writers = col_gen.iter_mut();
    visit_persistent_m31_to_u32_packed_rows(lookup_generator.cache, &layout, |_, addresses| {
        let input = persistent_m31_to_u32_input(&addresses, &lookup_generator.context_values)?;
        let (ranges, gate0, _, _) = persistent_m31_to_u32_lookup_terms(&addresses, input);
        let writer = writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction has too many rows",
        ))?;
        let denom0: PackedQM31 = common_lookup_elements.combine(&ranges[2]);
        let denom1: PackedQM31 = common_lookup_elements.combine(&gate0);
        writer.write_frac(denom0 + denom1, denom0 * denom1);
        Ok(())
    })?;
    if writers.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction did not fill its second lookup column",
        ));
    }
    drop(writers);
    col_gen.finalize_col();

    let mut col_gen = logup_gen.new_col();
    let mut writers = col_gen.iter_mut();
    visit_persistent_m31_to_u32_packed_rows(lookup_generator.cache, &layout, |_, addresses| {
        let input = persistent_m31_to_u32_input(&addresses, &lookup_generator.context_values)?;
        let (_, _, gate1, multiplicity) = persistent_m31_to_u32_lookup_terms(&addresses, input);
        let writer = writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction has too many rows",
        ))?;
        let denominator: PackedQM31 = common_lookup_elements.combine(&gate1);
        writer.write_frac(-PackedQM31::one() * multiplicity, denominator);
        Ok(())
    })?;
    if writers.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "M31-to-u32 persistent interaction did not fill its final lookup column",
        ));
    }
    drop(writers);
    col_gen.finalize_col();

    let (trace, claimed_sum) = logup_gen.finalize_last();
    Ok((trace, InteractionClaim { claimed_sum }))
}

#[cfg(test)]
mod paged_tests {
    use circuit_common::N_RESERVED;
    use circuit_common::preprocessed::PreprocessedCircuit;
    use circuits::context::Context;
    use circuits::ops::guess;
    use circuits::wrappers::M31Wrapper;
    use stwo::core::channel::Blake2sChannel;
    use stwo::prover::backend::Column;
    use stwo_constraint_framework::TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES;

    use super::*;

    fn context(rows: usize) -> Context<QM31> {
        let mut context = Context::new(N_RESERVED);
        let mut last = context.zero();
        for row in 0..rows {
            let value = [0u32, 1, 65_535, 65_536, 65_537, 0x7fff_fffe][row % 6];
            let input = guess(&mut context, QM31::from(value));
            last = *circuits::blake::m31_to_u32(&mut context, M31Wrapper::new_unsafe(input)).raw();
        }
        context.set_outputs(&[last; N_RESERVED]);
        context
    }

    fn directory() -> tempfile::TempDir {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/m31-private-page-tests");
        std::fs::create_dir_all(&parent).unwrap();
        tempfile::Builder::new().prefix("case-").tempdir_in(parent).unwrap()
    }

    #[test]
    fn persistent_m31_to_u32_input_masks_both_u16_limbs_before_range_check_gathers() {
        let integers = [0u32, 1, 65_535, 65_536, 65_537, 0x7fff_fffe];
        let values = integers.map(QM31::from);
        let input_addresses = std::array::from_fn(|lane| (lane % values.len()) as u32);
        let addresses = [input_addresses, input_addresses, [1; N_LANES]];
        let input = persistent_m31_to_u32_input(&addresses, &ValuesView::Slice(&values)).unwrap();
        let low = input.1.low().as_m31().to_array();
        let high = input.1.high().as_m31().to_array();
        for lane in 0..N_LANES {
            let expected = integers[lane % integers.len()];
            assert_eq!(low[lane].0, expected & 0xffff);
            assert_eq!(high[lane].0, (expected >> 16) & 0xffff);
            assert!(low[lane].0 < 1 << 16);
            assert!(high[lane].0 < 1 << 15);
            assert_eq!(low[lane].0 | (high[lane].0 << 16), expected);
        }
    }

    fn budget(log: u32) -> TransactionPrivateLogupStoreBudget {
        let raw = TransactionInteractionStoreLayout {
            row_count: 1usize << log,
            column_count: 1,
            page_values: transaction_private_logup_page_values(log).unwrap(),
        };
        TransactionPrivateLogupStoreBudget {
            maximum_final_bytes: TransactionInteractionStoreLayout { column_count: 3, ..raw }
                .encoded_size_bytes()
                .unwrap(),
            maximum_scratch_bytes: raw.encoded_size_bytes().unwrap()
                + transaction_private_logup_prefix_scratch_bytes(log).unwrap(),
        }
    }

    fn fixture(
        rows: usize,
    ) -> (
        tempfile::TempDir,
        PersistentPreprocessedCircuit,
        Arc<TransactionPrivateInteractionStore>,
        u32,
        Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>,
        ClaimedSum,
    ) {
        let root = directory();
        let mut assignment = context(rows).finalize(false);
        assignment.validate_circuit();
        let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let reference_range =
            range_check_16::ClaimGenerator::new(preprocessed.preprocessed_trace.clone());
        let (expected_base, expected_claim, generator) =
            write_trace(assignment.values(), &preprocessed.preprocessed_trace, &reference_range);
        let expected_base = expected_base.to_evals();
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (expected_interaction, claim) = generator.write_interaction_trace(&elements);
        let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            context(rows).finalize(false),
            root.path().join("cache"),
            b"circuit-prover/m31-private-pages/v1",
        )
        .unwrap();
        let actual_range =
            range_check_16::ClaimGenerator::new(preprocessed.preprocessed_trace.clone());
        let log = expected_claim.log_size;
        let (base, actual_claim) = write_trace_pages_from_persistent_columns(
            assignment.values().into(),
            &cache,
            &actual_range,
            root.path().join("base"),
            [81; 32],
            transaction_private_logup_page_values(log).unwrap(),
        )
        .unwrap();
        assert_eq!(actual_claim.log_size, log);
        for page in 0..base.page_count(0).unwrap() {
            for (offset, value) in base.read_page(0, page).unwrap().into_iter().enumerate() {
                let row = page * base.metadata().page_values + offset;
                assert_eq!(
                    value.to_m31_array(),
                    std::array::from_fn(|coordinate| expected_base[coordinate].values.at(row))
                );
            }
        }
        let reference_range_trace = reference_range.write_trace().0.to_evals();
        let actual_range_trace = actual_range.write_trace().0.to_evals();
        for (expected, actual) in reference_range_trace.iter().zip(&actual_range_trace) {
            assert_eq!(expected.values.to_cpu(), actual.values.to_cpu());
        }
        drop(assignment);
        (root, cache, Arc::new(base), log, expected_interaction, claim.claimed_sum)
    }

    #[test]
    fn paged_m31_to_u32_matches_resident_base_range_counts_interaction_and_sum_across_pages() {
        let (root, cache, base, log, expected, expected_sum) =
            fixture(TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES + 17);
        assert!(base.page_count(0).unwrap() > 1);
        let generator = PagedLookupGenerator::new(&cache, base.clone(), log, [81; 32]).unwrap();
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (actual, sum) = write_interaction_trace_pages(
            log,
            generator,
            &elements,
            root.path().join("interaction"),
            root.path().join("scratch"),
            transaction_private_logup_page_values(log).unwrap(),
            budget(log),
        )
        .unwrap();
        assert_eq!(sum, expected_sum);
        assert_eq!(actual.metadata().column_count, 3);
        for column in 0..3 {
            for page in 0..actual.page_count(column).unwrap() {
                for (offset, value) in
                    actual.read_page(column, page).unwrap().into_iter().enumerate()
                {
                    let row = page * actual.metadata().page_values + offset;
                    assert_eq!(
                        value.to_m31_array(),
                        std::array::from_fn(|coordinate| expected[column * 4 + coordinate]
                            .values
                            .at(row))
                    );
                }
            }
        }
        actual.remove().unwrap();
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_m31_to_u32_rejects_context_or_ssd_budget_before_publication() {
        let (root, cache, base, log, _, _) = fixture(17);
        assert!(PagedLookupGenerator::new(&cache, base.clone(), log, [82; 32]).is_err());
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        for scratch in [false, true] {
            let mut limit = budget(log);
            if scratch {
                limit.maximum_scratch_bytes -= 1;
            } else {
                limit.maximum_final_bytes -= 1;
            }
            let destination = root.path().join(format!("rejected-{scratch}"));
            let generator = PagedLookupGenerator::new(&cache, base.clone(), log, [81; 32]).unwrap();
            assert!(
                write_interaction_trace_pages(
                    log,
                    generator,
                    &elements,
                    &destination,
                    root.path().join("scratch"),
                    transaction_private_logup_page_values(log).unwrap(),
                    limit
                )
                .is_err()
            );
            assert!(!destination.exists());
        }
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_m31_to_u32_rejects_private_or_late_static_corruption_without_publication() {
        for corrupt_static in [false, true] {
            let (root, cache, base, log, _, _) = fixture(17);
            let path = if corrupt_static {
                let column = cache
                    .metadata()
                    .columns
                    .iter()
                    .position(|column| column.id.id == "m31_to_u32_multiplicity")
                    .unwrap();
                cache.root().join(format!("column-{column:06}.bin"))
            } else {
                root.path().join("base/column-000000.bin")
            };
            let mut bytes = std::fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(path, bytes).unwrap();
            let generator = PagedLookupGenerator::new(&cache, base.clone(), log, [81; 32]).unwrap();
            let destination = root.path().join("rejected");
            let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
            assert!(
                write_interaction_trace_pages(
                    log,
                    generator,
                    &elements,
                    &destination,
                    root.path().join("scratch"),
                    transaction_private_logup_page_values(log).unwrap(),
                    budget(log)
                )
                .is_err()
            );
            assert!(!destination.exists());
            Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
        }
    }

    #[test]
    fn paged_m31_to_u32_base_never_publishes_after_late_source_error() {
        let (root, cache, base, log, _, _) = fixture(17);
        let column = cache
            .metadata()
            .columns
            .iter()
            .position(|column| column.id.id == "m31_to_u32_multiplicity")
            .unwrap();
        let path = cache.root().join(format!("column-{column:06}.bin"));
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(path, bytes).unwrap();
        let mut assignment = context(17).finalize(false);
        let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let range = range_check_16::ClaimGenerator::new(preprocessed.preprocessed_trace.clone());
        let destination = root.path().join("rejected-base");
        assert!(
            write_trace_pages_from_persistent_columns(
                assignment.values().into(),
                &cache,
                &range,
                &destination,
                [81; 32],
                transaction_private_logup_page_values(log).unwrap(),
            )
            .is_err()
        );
        assert!(!destination.exists());
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }
}
