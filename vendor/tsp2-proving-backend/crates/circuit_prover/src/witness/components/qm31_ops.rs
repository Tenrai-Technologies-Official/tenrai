use std::fmt;
use std::path::Path;

use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit,
    PersistentPreprocessedGroupVisitError,
};
use num_traits::Zero;
use rayon::slice::{ParallelSlice, ParallelSliceMut};
use stwo_constraint_framework::{
    TransactionInteractionStoreContext, TransactionInteractionStoreError,
    TransactionInteractionStoreLayout, TransactionPrivateInteractionColumnWriter,
    TransactionPrivateInteractionStore, TransactionPrivateInteractionStoreWriter,
    TransactionPrivateLogupStoreBudget, accumulate_transaction_private_logup_page,
    transaction_private_logup_page_values, transaction_private_logup_prefix_scratch_bytes,
    write_transaction_private_logup_prefix,
};

use crate::circuit_air::components::qm_31_ops::N_TRACE_COLUMNS;
use crate::witness::components::prelude::*;

pub type InputType = [[M31; 4]; 3];
pub type PackedInputType = [[PackedM31; 4]; 3];

const QM31_OPS_SECURE_TRACE_COLUMNS: usize = 3;
const _: () = assert!(N_TRACE_COLUMNS == QM31_OPS_SECURE_TRACE_COLUMNS * 4);

#[derive(Debug)]
pub(crate) enum PersistentQm31OpsPageTraceError {
    Cache(PersistentPreprocessedCacheError),
    Store(TransactionInteractionStoreError),
}

impl fmt::Display for PersistentQm31OpsPageTraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Store(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PersistentQm31OpsPageTraceError {}

impl From<PersistentPreprocessedCacheError> for PersistentQm31OpsPageTraceError {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}

impl From<TransactionInteractionStoreError> for PersistentQm31OpsPageTraceError {
    fn from(error: TransactionInteractionStoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug)]
enum PersistentPackedRowsError<E> {
    Cache(PersistentPreprocessedCacheError),
    Visitor(E),
}

fn collapse_persistent_packed_rows_error(
    error: PersistentPackedRowsError<PersistentPreprocessedCacheError>,
) -> PersistentPreprocessedCacheError {
    match error {
        PersistentPackedRowsError::Cache(error) | PersistentPackedRowsError::Visitor(error) => {
            error
        }
    }
}

struct PersistentQm31OpsLayout {
    log_size: ComponentLogSize,
    n_rows: usize,
    addresses: [PreProcessedColumnId; 3],
    multiplicities: PreProcessedColumnId,
}

fn persistent_qm31_ops_layout(
    cache: &PersistentPreprocessedCircuit,
    trace_generator: &Qm31OpsTraceGenerator,
) -> Result<PersistentQm31OpsLayout, PersistentPreprocessedCacheError> {
    let addresses = [
        PreProcessedColumnId { id: "qm31_ops_in0_address".to_owned() },
        PreProcessedColumnId { id: "qm31_ops_in1_address".to_owned() },
        PreProcessedColumnId { id: "qm31_ops_out_address".to_owned() },
    ];
    let multiplicities = PreProcessedColumnId { id: "qm31_ops_mults".to_owned() };
    let flags = [
        PreProcessedColumnId { id: "qm31_ops_add_flag".to_owned() },
        PreProcessedColumnId { id: "qm31_ops_sub_flag".to_owned() },
        PreProcessedColumnId { id: "qm31_ops_mul_flag".to_owned() },
        PreProcessedColumnId { id: "qm31_ops_pointwise_mul_flag".to_owned() },
    ];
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
    let n_rows = column_len(&addresses[0])?;
    if n_rows == 0 || n_rows < N_LANES || !n_rows.is_power_of_two() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent columns have an invalid logical length",
        ));
    }
    for id in addresses[1..].iter().chain(std::iter::once(&multiplicities)).chain(flags.iter()) {
        if column_len(id)? != n_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent columns have different logical lengths",
            ));
        }
    }
    if trace_generator.first_permutation_row != cache.metadata().first_permutation_row {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent permutation boundary does not match cache metadata",
        ));
    }
    if trace_generator.first_permutation_row > n_rows
        || !(n_rows - trace_generator.first_permutation_row).is_multiple_of(2)
    {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent permutation rows are malformed",
        ));
    }
    Ok(PersistentQm31OpsLayout { log_size: n_rows.ilog2(), n_rows, addresses, multiplicities })
}

/// Streams synchronized, verified persistent M31 columns into SIMD-sized
/// rows. Every result produced by its visitor is provisional until all column
/// payloads and their digests have been checked successfully.
fn visit_persistent_packed_rows<const N: usize, E>(
    cache: &PersistentPreprocessedCircuit,
    ids: [&PreProcessedColumnId; N],
    n_rows: usize,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; N]) -> Result<(), E>,
) -> Result<(), PersistentPackedRowsError<E>> {
    if N == 0 {
        return Err(PersistentPackedRowsError::Cache(
            PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent stream requires at least one column",
            ),
        ));
    }
    let mut expected_offset = 0;
    let mut pending = [[0_u32; N_LANES]; N];
    let mut pending_len = 0;
    let mut packed_row = 0;
    cache
        .try_visit_verified_segmented_m31_group(ids, |offset, columns| {
            if offset != expected_offset {
                return Err(PersistentPackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 persistent stream has a gap or overlap",
                    ),
                ));
            }
            if columns.iter().any(|column| column.len() != columns[0].len()) {
                return Err(PersistentPackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 persistent stream has different segment lengths",
                    ),
                ));
            }
            for row in 0..columns[0].len() {
                for column in 0..N {
                    pending[column][pending_len] = columns[column][row];
                }
                pending_len += 1;
                if pending_len != N_LANES {
                    continue;
                }
                visit(packed_row, pending).map_err(PersistentPackedRowsError::Visitor)?;
                packed_row += 1;
                pending_len = 0;
            }
            expected_offset = expected_offset.checked_add(columns[0].len()).ok_or(
                PersistentPackedRowsError::Cache(PersistentPreprocessedCacheError::InvalidFormat(
                    "QM31 persistent stream length overflows",
                )),
            )?;
            Ok(())
        })
        .map_err(|error| match error {
            PersistentPreprocessedGroupVisitError::Cache(error) => {
                PersistentPackedRowsError::Cache(error)
            }
            PersistentPreprocessedGroupVisitError::Visitor(error) => error,
        })?;
    if expected_offset != n_rows || pending_len != 0 || packed_row != n_rows / N_LANES {
        return Err(PersistentPackedRowsError::Cache(
            PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent stream did not fill the expected trace shape",
            ),
        ));
    }
    Ok(())
}

fn persistent_packed_component_inputs(
    packed_row: usize,
    addresses: &[[u32; N_LANES]; 3],
    context_values: &ValuesView<'_>,
    first_permutation_row: usize,
) -> Result<PackedInputType, PersistentPreprocessedCacheError> {
    let first_row = packed_row.checked_mul(N_LANES).ok_or(
        PersistentPreprocessedCacheError::InvalidFormat("QM31 persistent packed row overflows"),
    )?;
    let mut scalar = [[[M31::zero(); 4]; 3]; N_LANES];
    for lane in 0..N_LANES {
        let row = first_row + lane;
        if row < first_permutation_row {
            for wire in 0..3 {
                let address = addresses[wire][lane];
                if address_index(address) >= context_values.len() {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 persistent address stream contains an out-of-bounds witness address",
                    ));
                }
                scalar[lane][wire] = context_values[address_index(address)].to_m31_array();
            }
        } else {
            let address = if (row - first_permutation_row).is_multiple_of(2) {
                addresses[1][lane]
            } else {
                addresses[2][lane]
            };
            if address_index(address) >= context_values.len() {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "QM31 persistent permutation stream contains an out-of-bounds witness address",
                ));
            }
            let value = context_values[address_index(address)].to_m31_array();
            scalar[lane] = [QM31::zero().to_m31_array(), value, value];
        }
    }
    Ok(<InputType as Pack>::pack(scalar))
}

fn persistent_lookup_terms(
    addresses: &[[u32; N_LANES]; 3],
    inputs: PackedInputType,
) -> [[PackedM31; 6]; 3] {
    let relation = PackedM31::broadcast(M31::from(378353459));
    let pack_addresses = |addresses: &[u32; N_LANES]| {
        PackedM31::from_array(std::array::from_fn(|lane| M31::from(addresses[lane])))
    };
    let row = |addresses: &[u32; N_LANES], values: [PackedM31; 4]| {
        [relation, pack_addresses(addresses), values[0], values[1], values[2], values[3]]
    };
    [row(&addresses[0], inputs[0]), row(&addresses[1], inputs[1]), row(&addresses[2], inputs[2])]
}

fn assert_input_layout(
    in0_address: &[u32],
    in1_address: &[u32],
    out_address: &[u32],
    first_permutation_row: usize,
) {
    let n_rows = in0_address.len();
    assert_eq!(n_rows, in1_address.len());
    assert_eq!(n_rows, out_address.len());
    assert!(first_permutation_row <= n_rows);
    assert!((n_rows - first_permutation_row).is_multiple_of(2));
}

/// Retrieves the component's inputs from the context values, using the addresses provided in the
/// preprocessed trace.
pub fn extract_component_inputs<'a>(
    in0_address: &[u32],
    in1_address: &[u32],
    out_address: &[u32],
    context_values: impl Into<ValuesView<'a>>,
    trace_generator: &Qm31OpsTraceGenerator,
) -> Vec<InputType> {
    let context_values = context_values.into();
    let first_permutation_row = trace_generator.first_permutation_row;
    let n_total_rows = in0_address.len();
    assert_input_layout(in0_address, in1_address, out_address, first_permutation_row);

    let mut inputs = vec![[[M31::zero(); 4]; 3]; n_total_rows];

    // Handle non-permutation and permutation rows in parallel.
    let (non_perm_inputs, perm_inputs) = inputs.split_at_mut(first_permutation_row);
    let (non_perm_in0, _) = in0_address.split_at(first_permutation_row);
    let (non_perm_in1, perm_in1) = in1_address.split_at(first_permutation_row);
    let (non_perm_out, perm_out) = out_address.split_at(first_permutation_row);

    rayon::join(
        || {
            // Handle non-permutation rows.
            (non_perm_inputs, non_perm_in0, non_perm_in1, non_perm_out).into_par_iter().for_each(
                |(input, in0_address, in1_address, out_address)| {
                    *input = [in0_address, in1_address, out_address]
                        .map(|address| context_values[address_index(*address)].to_m31_array());
                },
            );
        },
        || {
            // Handle permutation rows in chunks of 2. The in0 address is always 0.
            let zero = QM31::zero().to_m31_array();
            (perm_inputs.par_chunks_mut(2), perm_in1.par_chunks(2), perm_out.par_chunks(2))
                .into_par_iter()
                .for_each(|(input_chunk, in1_chunk, out_chunk)| {
                    let input_value = context_values[address_index(in1_chunk[0])].to_m31_array();
                    input_chunk[0] = [zero, input_value, input_value];

                    let output_value = context_values[address_index(out_chunk[1])].to_m31_array();
                    input_chunk[1] = [zero, output_value, output_value];
                });
        },
    );

    inputs
}

/// Collects only one SIMD row of values. Permutation wires are virtual and
/// must not be used as indices into `context_values`.
fn packed_component_inputs(
    packed_row: usize,
    in0_address: &[u32],
    in1_address: &[u32],
    out_address: &[u32],
    context_values: ValuesView<'_>,
    first_permutation_row: usize,
) -> PackedInputType {
    let scalar: [InputType; N_LANES] = std::array::from_fn(|lane| {
        let row = packed_row * N_LANES + lane;
        if row < first_permutation_row {
            [in0_address[row], in1_address[row], out_address[row]]
                .map(|address| context_values[address_index(address)].to_m31_array())
        } else {
            let address = if (row - first_permutation_row).is_multiple_of(2) {
                in1_address[row]
            } else {
                out_address[row]
            };
            let value = context_values[address_index(address)].to_m31_array();
            [QM31::zero().to_m31_array(), value, value]
        }
    });
    <InputType as Pack>::pack(scalar)
}

pub fn write_trace<'a>(
    context_values: impl Into<ValuesView<'a>>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    trace_generator: &Qm31OpsTraceGenerator,
) -> (ComponentTrace<N_TRACE_COLUMNS>, ComponentLogSize, LookupGenerator<'a>) {
    let context_values = context_values.into();
    let flag_lengths = [
        "qm31_ops_add_flag",
        "qm31_ops_sub_flag",
        "qm31_ops_mul_flag",
        "qm31_ops_pointwise_mul_flag",
    ]
    .map(|id| preprocessed_trace.column_len(&PreProcessedColumnId { id: id.to_owned() }));
    let in0_address = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "qm31_ops_in0_address".to_owned() });
    let in1_address = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "qm31_ops_in1_address".to_owned() });
    let out_address = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "qm31_ops_out_address".to_owned() });
    let mults =
        preprocessed_trace.get_column(&PreProcessedColumnId { id: "qm31_ops_mults".to_owned() });

    let n_rows = in0_address.len();
    assert_input_layout(
        in0_address,
        in1_address,
        out_address,
        trace_generator.first_permutation_row,
    );
    assert_ne!(n_rows, 0);
    assert!(n_rows >= N_LANES);
    assert!(n_rows.is_power_of_two());
    for flag_len in flag_lengths {
        assert_eq!(flag_len, n_rows);
    }
    assert_eq!(mults.len(), n_rows);
    let log_size = n_rows.ilog2();

    let trace = write_trace_simd(
        context_values,
        [in0_address, in1_address, out_address],
        trace_generator.first_permutation_row,
    );

    let lookup_generator = LookupGenerator {
        context_values,
        preprocessed_trace,
        first_permutation_row: trace_generator.first_permutation_row,
        log_size,
    };
    (trace, log_size, lookup_generator)
}

/// Rebuilds the QM31 base trace by streaming its immutable address columns
/// from the verified persistent cache. The trace remains provisional until
/// every source column has passed its length, encoding and digest checks.
pub(crate) fn write_trace_from_persistent_qm31_addresses<'a, 'cache>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &'cache PersistentPreprocessedCircuit,
    trace_generator: &Qm31OpsTraceGenerator,
) -> Result<
    (ComponentTrace<N_TRACE_COLUMNS>, ComponentLogSize, PersistentLookupGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
> {
    let layout = persistent_qm31_ops_layout(cache, trace_generator)?;
    let context_values = context_values.into();
    let mut trace = ComponentTrace::<N_TRACE_COLUMNS>::zeroed(layout.log_size);
    let mut trace_rows = trace.iter_mut();

    visit_persistent_packed_rows(
        cache,
        [&layout.addresses[0], &layout.addresses[1], &layout.addresses[2]],
        layout.n_rows,
        |packed_row, columns| {
            let addresses = [columns[0], columns[1], columns[2]];
            let input = persistent_packed_component_inputs(
                packed_row,
                &addresses,
                &context_values,
                trace_generator.first_permutation_row,
            )?;
            let row = trace_rows.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent address stream has too many rows",
            ))?;
            for (column, value) in input.into_iter().flatten().enumerate() {
                *row[column] = value;
            }
            Ok(())
        },
    )
    .map_err(collapse_persistent_packed_rows_error)?;
    if trace_rows.next().is_some() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent address stream did not fill the expected trace shape",
        ));
    }
    Ok((
        trace,
        layout.log_size,
        PersistentLookupGenerator {
            context_values,
            cache,
            first_permutation_row: trace_generator.first_permutation_row,
            log_size: layout.log_size,
        },
    ))
}

fn flush_private_qm31_trace_page(
    writers: &mut [TransactionPrivateInteractionColumnWriter; QM31_OPS_SECURE_TRACE_COLUMNS],
    pages: &mut [Vec<SecureField>; QM31_OPS_SECURE_TRACE_COLUMNS],
) -> Result<(), TransactionInteractionStoreError> {
    let rows = pages[0].len();
    if rows == 0 || pages.iter().any(|page| page.len() != rows) {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "QM31 private trace pages have inconsistent row counts",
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

/// Emits the twelve QM31 base columns as three page-bounded secure-field
/// columns. The returned store contains transaction-private witness material;
/// it is not public preprocessing and retains no context-value reference.
pub(crate) fn write_trace_pages_from_persistent_qm31_addresses<'a>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &PersistentPreprocessedCircuit,
    trace_generator: &Qm31OpsTraceGenerator,
    private_destination: impl AsRef<Path>,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
) -> Result<(TransactionPrivateInteractionStore, ComponentLogSize), PersistentQm31OpsPageTraceError>
{
    let layout = persistent_qm31_ops_layout(cache, trace_generator)?;
    let context_values = context_values.into();
    let store_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: QM31_OPS_SECURE_TRACE_COLUMNS,
        page_values,
    };
    let mut store_writer = TransactionPrivateInteractionStoreWriter::begin(
        private_destination,
        nonsecret_context,
        store_layout,
    )?;
    let mut pages: [Vec<SecureField>; QM31_OPS_SECURE_TRACE_COLUMNS] =
        std::array::from_fn(|_| Vec::with_capacity(page_values));
    let mut source_error = None;
    let write_result =
        store_writer.write_column_group::<QM31_OPS_SECURE_TRACE_COLUMNS>(|writers| {
            let visit_result = visit_persistent_packed_rows(
                cache,
                [&layout.addresses[0], &layout.addresses[1], &layout.addresses[2]],
                layout.n_rows,
                |packed_row, columns| {
                    let addresses = [columns[0], columns[1], columns[2]];
                    let input = match persistent_packed_component_inputs(
                        packed_row,
                        &addresses,
                        &context_values,
                        trace_generator.first_permutation_row,
                    ) {
                        Ok(input) => input,
                        Err(error) => {
                            source_error = Some(error);
                            return Err(TransactionInteractionStoreError::InvalidFormat(
                                "QM31 persistent source failed while writing private trace pages",
                            ));
                        }
                    };
                    let lanes = input.map(|wire| wire.map(|coordinate| coordinate.to_array()));
                    for lane in 0..N_LANES {
                        for wire in 0..QM31_OPS_SECURE_TRACE_COLUMNS {
                            pages[wire].push(SecureField::from_m31_array(std::array::from_fn(
                                |coordinate| lanes[wire][coordinate][lane],
                            )));
                        }
                        if pages[0].len() == page_values {
                            flush_private_qm31_trace_page(writers, &mut pages)?;
                        }
                    }
                    Ok(())
                },
            );
            match visit_result {
                Ok(()) => {}
                Err(PersistentPackedRowsError::Cache(error)) => {
                    source_error = Some(error);
                    return Err(TransactionInteractionStoreError::InvalidFormat(
                        "QM31 persistent source failed while writing private trace pages",
                    ));
                }
                Err(PersistentPackedRowsError::Visitor(error)) => return Err(error),
            }
            if pages.iter().any(|page| page.len() != pages[0].len()) {
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "QM31 private trace pages have inconsistent row counts",
                ));
            }
            if !pages[0].is_empty() {
                flush_private_qm31_trace_page(writers, &mut pages)?;
            }
            Ok(())
        });
    if let Some(error) = source_error {
        return Err(PersistentQm31OpsPageTraceError::Cache(error));
    }
    write_result?;
    Ok((store_writer.finish()?, layout.log_size))
}

fn write_trace_simd<'a>(
    context_values: impl Into<ValuesView<'a>>,
    addresses: [&[u32]; 3],
    first_permutation_row: usize,
) -> ComponentTrace<N_TRACE_COLUMNS> {
    let context_values = context_values.into();
    let [raw_in0_address, raw_in1_address, raw_out_address] = addresses;
    assert_input_layout(raw_in0_address, raw_in1_address, raw_out_address, first_permutation_row);
    assert!(raw_in0_address.len() >= N_LANES && raw_in0_address.len().is_power_of_two());
    let n_packed_rows = raw_in0_address.len() / N_LANES;
    let log_n_packed_rows = n_packed_rows.ilog2();
    let log_size = log_n_packed_rows + LOG_N_LANES;
    // Inputs are indexed while filling the output. Initializing the trace
    // keeps a failed address lookup from dropping partially initialized data.
    let mut trace = ComponentTrace::<N_TRACE_COLUMNS>::zeroed(log_size);

    trace.par_iter_mut().enumerate().for_each(|(row_index, row)| {
        let qm_31_ops_input = packed_component_inputs(
            row_index,
            raw_in0_address,
            raw_in1_address,
            raw_out_address,
            context_values,
            first_permutation_row,
        );
        let in0_col0 = qm_31_ops_input[0][0];
        *row[0] = in0_col0;
        let in0_col1 = qm_31_ops_input[0][1];
        *row[1] = in0_col1;
        let in0_col2 = qm_31_ops_input[0][2];
        *row[2] = in0_col2;
        let in0_col3 = qm_31_ops_input[0][3];
        *row[3] = in0_col3;
        let in1_col4 = qm_31_ops_input[1][0];
        *row[4] = in1_col4;
        let in1_col5 = qm_31_ops_input[1][1];
        *row[5] = in1_col5;
        let in1_col6 = qm_31_ops_input[1][2];
        *row[6] = in1_col6;
        let in1_col7 = qm_31_ops_input[1][3];
        *row[7] = in1_col7;
        let out_col8 = qm_31_ops_input[2][0];
        *row[8] = out_col8;
        let out_col9 = qm_31_ops_input[2][1];
        *row[9] = out_col9;
        let out_col10 = qm_31_ops_input[2][2];
        *row[10] = out_col10;
        let out_col11 = qm_31_ops_input[2][3];
        *row[11] = out_col11;
    });

    trace
}

/// Binds the interaction lookup to the exact witness and immutable
/// preprocessed trace used for the base trace, without retaining lookup rows.
pub struct LookupGenerator<'a> {
    context_values: ValuesView<'a>,
    preprocessed_trace: Arc<PreProcessedTrace>,
    first_permutation_row: usize,
    log_size: u32,
}

/// Delays the QM31 interaction trace until the lookup challenges are known,
/// while retaining only a verified persistent-cache handle rather than the
/// four full static QM31 columns.
pub(crate) struct PersistentLookupGenerator<'a, 'cache> {
    context_values: ValuesView<'a>,
    cache: &'cache PersistentPreprocessedCircuit,
    first_permutation_row: usize,
    log_size: ComponentLogSize,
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
    ) -> Result<Self, PersistentQm31OpsPageTraceError> {
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: cache.metadata().first_permutation_row };
        let layout = persistent_qm31_ops_layout(cache, &trace_generator)?;
        if layout.log_size != log_size
            || base.metadata().row_count != layout.n_rows
            || base.metadata().column_count != QM31_OPS_SECURE_TRACE_COLUMNS
            || base.metadata().page_values != transaction_private_logup_page_values(log_size)?
        {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "QM31 private lookup base store does not match the cache and SIMD page layout",
            )
            .into());
        }
        if !base.is_bound_to_context(nonsecret_context) {
            return Err(TransactionInteractionStoreError::ContextMismatch.into());
        }
        Ok(Self { cache, base, log_size, nonsecret_context })
    }
}

/// Reconstructs both lookup columns in one cache/base pass, then applies the
/// existing last-column coset prefix. No context-value view is retained.
pub(crate) fn write_interaction_trace_pages(
    log_size: ComponentLogSize,
    generator: PagedLookupGenerator<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
    destination: impl AsRef<Path>,
    scratch: impl AsRef<Path>,
    page_values: usize,
    budget: TransactionPrivateLogupStoreBudget,
) -> Result<(TransactionPrivateInteractionStore, ClaimedSum), PersistentQm31OpsPageTraceError> {
    let page_length = transaction_private_logup_page_values(log_size)?;
    if generator.log_size != log_size || page_values != page_length {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "QM31 private interaction page shape differs from its base trace",
        )
        .into());
    }
    let trace_generator = Qm31OpsTraceGenerator {
        first_permutation_row: generator.cache.metadata().first_permutation_row,
    };
    let layout = persistent_qm31_ops_layout(generator.cache, &trace_generator)?;
    let output_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: 2,
        page_values,
    };
    let raw_bytes = output_layout.encoded_size_bytes()?;
    let prefix_bytes = transaction_private_logup_prefix_scratch_bytes(log_size)?;
    let required_scratch = raw_bytes.checked_add(prefix_bytes).ok_or(
        TransactionInteractionStoreError::InvalidLayout(
            "QM31 interaction scratch budget overflows",
        ),
    )?;
    if required_scratch > budget.maximum_scratch_bytes || raw_bytes > budget.maximum_final_bytes {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "QM31 private interaction exceeds its explicit SSD budget",
        )
        .into());
    }
    let mut output = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        generator.nonsecret_context,
        output_layout,
    )?;
    let mut raw = TransactionPrivateInteractionStoreWriter::begin_for_same_context(
        scratch.as_ref().join("qm31-raw"),
        &output,
        output_layout,
    )?;
    let mut numerator: [Vec<PackedQM31>; 2] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut denominator: [Vec<PackedQM31>; 2] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut base_pages: [Vec<SecureField>; 3] = std::array::from_fn(|_| Vec::new());
    let mut replay_error = None;
    let write_result = raw.write_column_group::<2>(|writers| {
        let result = visit_persistent_packed_rows(
            generator.cache,
            [
                &layout.addresses[0],
                &layout.addresses[1],
                &layout.addresses[2],
                &layout.multiplicities,
            ],
            layout.n_rows,
            |packed_row, columns| -> Result<(), PersistentQm31OpsPageTraceError> {
                let scalar_row = packed_row * N_LANES;
                let offset = scalar_row % page_values;
                let page = scalar_row / page_values;
                if offset == 0 {
                    for (wire, values) in base_pages.iter_mut().enumerate() {
                        *values = generator.base.read_page(wire, page)?;
                        if values.len() != page_values {
                            return Err(TransactionInteractionStoreError::InvalidFormat(
                                "QM31 private base page has a different row count",
                            )
                            .into());
                        }
                    }
                }
                let inputs = std::array::from_fn(|wire| {
                    PackedQM31::from_array(
                        base_pages[wire][offset..offset + N_LANES]
                            .try_into()
                            .expect("QM31 SIMD base page alignment"),
                    )
                    .into_packed_m31s()
                });
                let addresses = [columns[0], columns[1], columns[2]];
                let terms = persistent_lookup_terms(&addresses, inputs);
                let denom0: PackedQM31 = common_lookup_elements.combine(&terms[0]);
                let denom1: PackedQM31 = common_lookup_elements.combine(&terms[1]);
                numerator[0].push(denom0 + denom1);
                denominator[0].push(denom0 * denom1);
                let multiplicities = PackedM31::from_array(columns[3].map(M31::from));
                numerator[1].push(-PackedQM31::one() * multiplicities);
                denominator[1].push(common_lookup_elements.combine(&terms[2]));
                if offset + N_LANES == page_values {
                    let first = accumulate_transaction_private_logup_page(
                        log_size,
                        page * page_values,
                        &numerator[0],
                        &denominator[0],
                        None,
                    )?;
                    let second = accumulate_transaction_private_logup_page(
                        log_size,
                        page * page_values,
                        &numerator[1],
                        &denominator[1],
                        Some(&first),
                    )?;
                    writers[0].write_page(&first)?;
                    writers[1].write_page(&second)?;
                    for values in numerator.iter_mut().chain(denominator.iter_mut()) {
                        values.clear();
                    }
                }
                Ok(())
            },
        );
        if let Err(error) = result {
            replay_error = Some(match error {
                PersistentPackedRowsError::Cache(error) => {
                    PersistentQm31OpsPageTraceError::Cache(error)
                }
                PersistentPackedRowsError::Visitor(error) => error,
            });
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "QM31 private interaction source verification failed",
            ));
        }
        if numerator.iter().chain(denominator.iter()).any(|values| !values.is_empty()) {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "QM31 private interaction ended with a partial SIMD page",
            ));
        }
        Ok(())
    });
    if let Some(error) = replay_error {
        return Err(error);
    }
    write_result?;
    let first = raw.sealed_column(0)?;
    let last = raw.sealed_column(1)?;
    output.write_column(0, |writer| {
        for page in 0..first.page_count() {
            writer.write_page(&first.read_page(page)?)?;
        }
        Ok(())
    })?;
    let claimed_sum = write_transaction_private_logup_prefix(
        &mut output,
        1,
        log_size,
        &last,
        scratch.as_ref().join("qm31-prefix"),
        budget.maximum_scratch_bytes - raw_bytes,
    )?;
    Ok((output.finish()?, claimed_sum))
}

struct LookupInputs<'a> {
    context_values: ValuesView<'a>,
    addresses: [&'a [u32]; 3],
    multiplicities: &'a [u32],
    first_permutation_row: usize,
}

impl<'a> LookupInputs<'a> {
    fn assert_layout(&self, log_size: u32) {
        let [in0, in1, out] = self.addresses;
        assert_input_layout(in0, in1, out, self.first_permutation_row);
        let n_rows = in0.len();
        assert!(n_rows >= N_LANES && n_rows.is_power_of_two());
        assert_eq!(self.multiplicities.len(), n_rows);
        assert_eq!(n_rows.ilog2(), log_size);
    }

    fn row(&self, packed_row: usize) -> LookupRow {
        let [in0, in1, out] = self.addresses;
        let inputs = packed_component_inputs(
            packed_row,
            in0,
            in1,
            out,
            self.context_values,
            self.first_permutation_row,
        );
        let relation = PackedM31::broadcast(M31::from(378353459));
        let pack_column = |column: &[u32]| {
            PackedM31::from_array(std::array::from_fn(|lane| {
                M31::from(column[packed_row * N_LANES + lane])
            }))
        };
        let row = |address: &[u32], values: [PackedM31; 4]| {
            [relation, pack_column(address), values[0], values[1], values[2], values[3]]
        };
        LookupRow {
            in_0: row(in0, inputs[0]),
            in_1: row(in1, inputs[1]),
            out: row(out, inputs[2]),
            mults: pack_column(self.multiplicities),
        }
    }
}

struct LookupRow {
    in_0: [PackedM31; 6],
    in_1: [PackedM31; 6],
    out: [PackedM31; 6],
    mults: PackedM31,
}

pub fn write_interaction_trace(
    log_size: u32,
    lookup_generator: LookupGenerator<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, ClaimedSum) {
    assert_eq!(log_size, lookup_generator.log_size);
    let trace = &lookup_generator.preprocessed_trace;
    let inputs = LookupInputs {
        context_values: lookup_generator.context_values,
        addresses: [
            trace.get_column(&PreProcessedColumnId { id: "qm31_ops_in0_address".to_owned() }),
            trace.get_column(&PreProcessedColumnId { id: "qm31_ops_in1_address".to_owned() }),
            trace.get_column(&PreProcessedColumnId { id: "qm31_ops_out_address".to_owned() }),
        ],
        multiplicities: trace.get_column(&PreProcessedColumnId { id: "qm31_ops_mults".to_owned() }),
        first_permutation_row: lookup_generator.first_permutation_row,
    };
    write_interaction_trace_from_inputs(log_size, &inputs, common_lookup_elements)
}

/// Replays the verified persistent QM31 columns for the interaction trace.
/// This intentionally performs a second bounded cache pass after the lookup
/// challenges are sampled; it avoids retaining address or multiplicity
/// columns in RAM and returns no trace if any source payload is corrupt.
pub(crate) fn write_interaction_trace_from_persistent(
    log_size: ComponentLogSize,
    lookup_generator: PersistentLookupGenerator<'_, '_>,
    common_lookup_elements: &relations::CommonLookupElements,
) -> Result<
    (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, ClaimedSum),
    PersistentPreprocessedCacheError,
> {
    if log_size != lookup_generator.log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent interaction log size does not match base trace",
        ));
    }
    let trace_generator =
        Qm31OpsTraceGenerator { first_permutation_row: lookup_generator.first_permutation_row };
    let layout = persistent_qm31_ops_layout(lookup_generator.cache, &trace_generator)?;
    if layout.log_size != log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 persistent interaction log size does not match cache metadata",
        ));
    }

    let mut logup_gen = LogupTraceGenerator::new(log_size);
    {
        let mut col_gen = logup_gen.new_col();
        let mut writers = col_gen.iter_mut();
        visit_persistent_packed_rows(
            lookup_generator.cache,
            [&layout.addresses[0], &layout.addresses[1], &layout.addresses[2]],
            layout.n_rows,
            |packed_row, columns| {
                let addresses = [columns[0], columns[1], columns[2]];
                let inputs = persistent_packed_component_inputs(
                    packed_row,
                    &addresses,
                    &lookup_generator.context_values,
                    lookup_generator.first_permutation_row,
                )?;
                let terms = persistent_lookup_terms(&addresses, inputs);
                let writer =
                    writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 persistent interaction has too many rows",
                    ))?;
                let denom0: PackedQM31 = common_lookup_elements.combine(&terms[0]);
                let denom1: PackedQM31 = common_lookup_elements.combine(&terms[1]);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
                Ok(())
            },
        )
        .map_err(collapse_persistent_packed_rows_error)?;
        if writers.next().is_some() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent interaction did not fill the expected first lookup column",
            ));
        }
        drop(writers);
        col_gen.finalize_col();
    }
    {
        let mut col_gen = logup_gen.new_col();
        let mut writers = col_gen.iter_mut();
        visit_persistent_packed_rows(
            lookup_generator.cache,
            [
                &layout.addresses[0],
                &layout.addresses[1],
                &layout.addresses[2],
                &layout.multiplicities,
            ],
            layout.n_rows,
            |packed_row, columns| {
                let addresses = [columns[0], columns[1], columns[2]];
                let inputs = persistent_packed_component_inputs(
                    packed_row,
                    &addresses,
                    &lookup_generator.context_values,
                    lookup_generator.first_permutation_row,
                )?;
                let terms = persistent_lookup_terms(&addresses, inputs);
                let multiplicities = PackedM31::from_array(columns[3].map(M31::from));
                let writer =
                    writers.next().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 persistent interaction has too many rows",
                    ))?;
                let denom: PackedQM31 = common_lookup_elements.combine(&terms[2]);
                writer.write_frac(-PackedQM31::one() * multiplicities, denom);
                Ok(())
            },
        )
        .map_err(collapse_persistent_packed_rows_error)?;
        if writers.next().is_some() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 persistent interaction did not fill the expected second lookup column",
            ));
        }
        drop(writers);
        col_gen.finalize_col();
    }
    Ok(logup_gen.finalize_last())
}

fn write_interaction_trace_from_inputs(
    log_size: u32,
    inputs: &LookupInputs<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, ClaimedSum) {
    inputs.assert_layout(log_size);
    let mut logup_gen = unsafe { LogupTraceGenerator::uninitialized(log_size) };

    // Sum logup terms in pairs.
    let mut col_gen = logup_gen.new_col();
    col_gen.par_iter_mut().enumerate().for_each(|(row_index, writer)| {
        let row = inputs.row(row_index);
        let denom0: PackedQM31 = common_lookup_elements.combine(&row.in_0);
        let denom1: PackedQM31 = common_lookup_elements.combine(&row.in_1);
        writer.write_frac(denom0 + denom1, denom0 * denom1);
    });
    col_gen.finalize_col();

    // Sum last logup term.
    let mut col_gen = logup_gen.new_col();
    col_gen.par_iter_mut().enumerate().for_each(|(row_index, writer)| {
        let row = inputs.row(row_index);
        let denom = common_lookup_elements.combine(&row.out);
        writer.write_frac(-PackedQM31::one() * row.mults, denom);
    });
    col_gen.finalize_col();

    let (trace, claimed_sum) = logup_gen.finalize_last();

    (trace, claimed_sum)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use circuit_common::preprocessed::{PersistentPreprocessedCircuit, PreprocessedCircuit};
    use circuits::context::{ChunkedValues, Context, VALUES_PER_CHUNK};
    use circuits::ops;
    use stwo::core::channel::Blake2sChannel;

    use super::*;

    fn persistent_qm31_context() -> Context<QM31> {
        let mut context = Context::<QM31>::new(0);
        let one = context.one();
        let two = ops::add(&mut context, one, one);
        let four = ops::mul(&mut context, two, two);
        let difference = ops::sub(&mut context, four, one);
        let pointwise = ops::pointwise_mul(&mut context, two, difference);
        let permuted = ops::permute(&mut context, &[two, difference, pointwise], |values| {
            vec![values[2], values[0], values[1]]
        });
        ops::output(&mut context, permuted[0]);
        context
    }

    fn persistent_column_path(
        cache: &PersistentPreprocessedCircuit,
        id: &str,
    ) -> std::path::PathBuf {
        let index = cache
            .metadata()
            .columns
            .iter()
            .position(|column| column.id.id == id)
            .expect("persistent test cache contains the requested QM31 column");
        cache.root().join(format!("column-{index:06}.bin"))
    }

    fn private_page_test_directory(label: &str) -> tempfile::TempDir {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("qm31-private-page-tests");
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
        let mut assignment = persistent_qm31_context().finalize(false);
        assignment.validate_circuit();
        let cache_assignment = persistent_qm31_context().finalize(false);
        cache_assignment.validate_circuit();
        let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: preprocessed.first_permutation_row };
        let (_, log_size, lookup) = write_trace(
            assignment.values(),
            preprocessed.preprocessed_trace.clone(),
            &trace_generator,
        );
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (expected, claimed_sum) = write_interaction_trace(log_size, lookup, &elements);
        let directory = private_page_test_directory("interaction-pages-");
        let path = directory.path().join("static");
        let binding = b"circuit-prover/qm31-paged-interaction/v1";
        let digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            cache_assignment,
            &path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let cache = PersistentPreprocessedCircuit::open_verified(&path, binding, &digest).unwrap();
        let (base, actual_log) = write_trace_pages_from_persistent_qm31_addresses(
            assignment.values(),
            &cache,
            &trace_generator,
            directory.path().join("base"),
            [0xb1; 32],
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
            column_count: 2,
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
    fn paged_qm31_interaction_matches_resident_after_witness_release() {
        let (directory, cache, base, log_size, expected, expected_sum) =
            prepared_paged_interaction_fixture();
        let generator =
            PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xb1; 32]).unwrap();
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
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
        assert_eq!(actual.metadata().column_count, 2);
        for column in 0..2 {
            for page in 0..actual.page_count(column).unwrap() {
                for (offset, value) in
                    actual.read_page(column, page).unwrap().into_iter().enumerate()
                {
                    let row = page * actual.metadata().page_values + offset;
                    assert_eq!(
                        value.to_m31_array(),
                        std::array::from_fn(|coordinate| expected[4 * column + coordinate]
                            .values
                            .as_slice()[row])
                    );
                }
            }
        }
        actual.remove().unwrap();
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_qm31_interaction_rejects_context_and_ssd_budget_mismatches() {
        let (directory, cache, base, log_size, _, _) = prepared_paged_interaction_fixture();
        assert!(matches!(
            PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xb2; 32]),
            Err(PersistentQm31OpsPageTraceError::Store(
                TransactionInteractionStoreError::ContextMismatch
            ))
        ));
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        for scratch_too_small in [false, true] {
            let mut budget = paged_interaction_budget(log_size);
            if scratch_too_small {
                budget.maximum_scratch_bytes -= 1;
            } else {
                budget.maximum_final_bytes -= 1;
            }
            let destination = directory.path().join(format!("budget-{scratch_too_small}"));
            let generator =
                PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xb1; 32]).unwrap();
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
                Err(PersistentQm31OpsPageTraceError::Store(
                    TransactionInteractionStoreError::InvalidLayout(_)
                ))
            ));
            assert!(!destination.exists());
        }
        Arc::try_unwrap(base).ok().unwrap().remove().unwrap();
    }

    #[test]
    fn paged_qm31_interaction_rejects_base_or_late_multiplicity_corruption_without_publication() {
        for corrupt_static in [false, true] {
            let (directory, cache, base, log_size, _, _) = prepared_paged_interaction_fixture();
            let path = if corrupt_static {
                persistent_column_path(&cache, "qm31_ops_mults")
            } else {
                directory.path().join("base").join("column-000002.bin")
            };
            let mut bytes = std::fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(path, bytes).unwrap();
            let generator =
                PagedLookupGenerator::new(&cache, base.clone(), log_size, [0xb1; 32]).unwrap();
            let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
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

    #[test]
    fn paged_persistent_qm31_base_trace_matches_resident_rows_and_binds_context() {
        let mut in_memory_assignment = persistent_qm31_context().finalize(false);
        let persistent_assignment = persistent_qm31_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut in_memory_assignment);
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: in_memory.first_permutation_row };
        let (expected_trace, expected_log_size, _) = write_trace(
            in_memory_assignment.values(),
            in_memory.preprocessed_trace.clone(),
            &trace_generator,
        );
        let directory = private_page_test_directory("parity-");
        let cache_path = directory.path().join("qm31-addresses");
        let binding = b"circuit-prover/qm31-private-pages-parity/v1";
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
        let context = [0x51; 32];
        let page_values = 7;
        let (store, actual_log_size) = write_trace_pages_from_persistent_qm31_addresses(
            in_memory_assignment.values(),
            &persistent,
            &trace_generator,
            &private_destination,
            context,
            page_values,
        )
        .unwrap();

        assert_eq!(actual_log_size, expected_log_size);
        assert_eq!(store.metadata().row_count, 1_usize << expected_log_size);
        assert_eq!(store.metadata().column_count, QM31_OPS_SECURE_TRACE_COLUMNS);
        assert_eq!(store.metadata().page_values, page_values);
        assert!(trace_generator.first_permutation_row < store.metadata().row_count);
        for wire in 0..QM31_OPS_SECURE_TRACE_COLUMNS {
            for row in 0..store.metadata().row_count {
                let page = store.read_page(wire, row / page_values).unwrap();
                let expected = SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    expected_trace.row_at(row)[wire * 4 + coordinate]
                }));
                assert_eq!(page[row % page_values], expected, "wire {wire}, row {row}");
            }
        }

        let content_digest = store.metadata().content_digest;
        assert!(matches!(
            TransactionPrivateInteractionStore::open_verified(
                &private_destination,
                [0x52; 32],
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
    fn paged_persistent_qm31_source_corruption_never_publishes_private_pages() {
        let mut layout_assignment = persistent_qm31_context().finalize(false);
        let persistent_assignment = persistent_qm31_context().finalize(false);
        layout_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut layout_assignment);
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: in_memory.first_permutation_row };
        let directory = private_page_test_directory("late-source-failure-");
        let cache_path = directory.path().join("qm31-addresses");
        let binding = b"circuit-prover/qm31-private-pages-integrity/v1";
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

        let source = persistent_column_path(&persistent, "qm31_ops_out_address");
        let mut bytes = std::fs::read(&source).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&source, bytes).unwrap();

        let private_destination = directory.path().join("private-pages");
        let result = write_trace_pages_from_persistent_qm31_addresses(
            layout_assignment.values(),
            &persistent,
            &trace_generator,
            &private_destination,
            [0x61; 32],
            7,
        );
        assert!(matches!(result, Err(PersistentQm31OpsPageTraceError::Cache(_))));
        assert!(!private_destination.exists());
    }

    #[test]
    fn persistent_qm31_columns_match_in_memory_trace_and_interaction() {
        let mut in_memory_assignment = persistent_qm31_context().finalize(false);
        let persistent_assignment = persistent_qm31_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();

        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut in_memory_assignment);
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: in_memory.first_permutation_row };
        let (expected_trace, expected_log_size, expected_lookup) = write_trace(
            in_memory_assignment.values(),
            in_memory.preprocessed_trace.clone(),
            &trace_generator,
        );

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("qm31-addresses");
        let binding = b"circuit-prover/qm31-persistent-stream-parity/v1";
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
            write_trace_from_persistent_qm31_addresses(
                in_memory_assignment.values(),
                &persistent,
                &trace_generator,
            )
            .unwrap();

        assert_eq!(actual_log_size, expected_log_size);
        for row in 0..(1_usize << expected_log_size) {
            assert_eq!(actual_trace.row_at(row), expected_trace.row_at(row));
        }

        let lookup_elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (expected_interaction, expected_sum) =
            write_interaction_trace(expected_log_size, expected_lookup, &lookup_elements);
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
    fn persistent_qm31_interaction_rejects_a_late_multiplicity_corruption() {
        let mut in_memory_assignment = persistent_qm31_context().finalize(false);
        let persistent_assignment = persistent_qm31_context().finalize(false);
        in_memory_assignment.validate_circuit();
        persistent_assignment.validate_circuit();
        let in_memory = PreprocessedCircuit::preprocess_circuit(&mut in_memory_assignment);
        let trace_generator =
            Qm31OpsTraceGenerator { first_permutation_row: in_memory.first_permutation_row };

        let directory = tempfile::tempdir().unwrap();
        let cache_path = directory.path().join("qm31-addresses");
        let binding = b"circuit-prover/qm31-persistent-stream-integrity/v1";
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
        let (_, log_size, lookup) = write_trace_from_persistent_qm31_addresses(
            in_memory_assignment.values(),
            &persistent,
            &trace_generator,
        )
        .unwrap();

        let path = persistent_column_path(&persistent, "qm31_ops_mults");
        let mut bytes = std::fs::read(&path).unwrap();
        // Keep the raw segment well formed and its value canonical so the
        // authenticated payload digest, rather than a parser shortcut, closes
        // the cache-admission boundary.
        bytes[9] ^= 1;
        std::fs::write(path, bytes).unwrap();

        let lookup_elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        assert!(matches!(
            write_interaction_trace_from_persistent(log_size, lookup, &lookup_elements),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn slice_and_chunked_witness_generate_identical_trace_and_interactions() {
        let mut values: Vec<_> = (0..VALUES_PER_CHUNK + N_LANES + 1)
            .map(|i| {
                let i = u32::try_from(i).unwrap();
                QM31::from_u32_unchecked(i, i + 1, i + 2, i + 3)
            })
            .collect();
        values[0] = QM31::zero();
        let mut chunked = ChunkedValues::default();
        for &value in &values {
            chunked.push(value);
        }
        let n_rows = 2 * N_LANES;
        let multiplicities: Vec<_> = (0..n_rows).map(|i| u32::try_from(i % 5).unwrap()).collect();
        for first_permutation_row in [N_LANES, n_rows] {
            let mut in0: Vec<_> = (0..n_rows)
                .map(|i| u32::try_from(VALUES_PER_CHUNK - N_LANES + i).unwrap())
                .collect();
            let mut in1: Vec<_> = (0..n_rows)
                .map(|i| u32::try_from(VALUES_PER_CHUNK + i % N_LANES).unwrap())
                .collect();
            let mut out: Vec<_> = (0..n_rows)
                .map(|i| u32::try_from(VALUES_PER_CHUNK - 1 - i % N_LANES).unwrap())
                .collect();
            for row in (first_permutation_row..n_rows).step_by(2) {
                in0[row] = 0;
                in0[row + 1] = 0;
                out[row] = u32::try_from(values.len() + row).unwrap();
                in1[row + 1] = out[row];
                out[row + 1] = in1[row];
            }
            let slice_trace = write_trace_simd(&values, [&in0, &in1, &out], first_permutation_row);
            let chunked_trace =
                write_trace_simd(&chunked, [&in0, &in1, &out], first_permutation_row);
            for row in 0..n_rows {
                assert_eq!(slice_trace.row_at(row), chunked_trace.row_at(row));
            }

            let lookup = |context_values| LookupInputs {
                context_values,
                addresses: [&in0, &in1, &out],
                multiplicities: &multiplicities,
                first_permutation_row,
            };
            let slice_lookup = lookup((&values).into());
            let chunked_lookup = lookup((&chunked).into());
            let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
            let (slice_interaction, slice_sum) =
                write_interaction_trace_from_inputs(n_rows.ilog2(), &slice_lookup, &elements);
            let (chunked_interaction, chunked_sum) =
                write_interaction_trace_from_inputs(n_rows.ilog2(), &chunked_lookup, &elements);
            assert_eq!(slice_sum, chunked_sum);
            assert_eq!(slice_interaction.len(), chunked_interaction.len());
            for (slice, chunked) in slice_interaction.iter().zip(&chunked_interaction) {
                assert_eq!(slice.domain, chunked.domain);
                assert_eq!(slice.values.as_slice(), chunked.values.as_slice());
            }
        }
    }

    // Reconstruct the prior stored-tuple path from scalar rows so the
    // interaction test has an independent reference for both lookup passes.
    fn reference_interaction(
        inputs: &LookupInputs<'_>,
        elements: &relations::CommonLookupElements,
    ) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, ClaimedSum) {
        let [in0, in1, out] = inputs.addresses;
        let scalar = extract_component_inputs(
            in0,
            in1,
            out,
            inputs.context_values,
            &Qm31OpsTraceGenerator { first_permutation_row: inputs.first_permutation_row },
        );
        let packed_rows: Vec<LookupRow> = (0..in0.len() / N_LANES)
            .map(|packed| {
                let pack_address = |column: &[u32]| {
                    PackedM31::from_array(std::array::from_fn(|lane| {
                        M31::from(column[packed * N_LANES + lane])
                    }))
                };
                let pack_value = |wire: usize, coordinate: usize| {
                    PackedM31::from_array(std::array::from_fn(|lane| {
                        scalar[packed * N_LANES + lane][wire][coordinate]
                    }))
                };
                let row = |wire, addresses: &[u32]| {
                    [
                        PackedM31::broadcast(M31::from(378353459)),
                        pack_address(addresses),
                        pack_value(wire, 0),
                        pack_value(wire, 1),
                        pack_value(wire, 2),
                        pack_value(wire, 3),
                    ]
                };
                LookupRow {
                    in_0: row(0, in0),
                    in_1: row(1, in1),
                    out: row(2, out),
                    mults: pack_address(inputs.multiplicities),
                }
            })
            .collect();
        let mut logup_gen = LogupTraceGenerator::new(in0.len().ilog2());
        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &packed_rows).into_par_iter().for_each(|(writer, row)| {
            let denom0: PackedQM31 = elements.combine(&row.in_0);
            let denom1: PackedQM31 = elements.combine(&row.in_1);
            writer.write_frac(denom0 + denom1, denom0 * denom1);
        });
        col_gen.finalize_col();
        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &packed_rows).into_par_iter().for_each(|(writer, row)| {
            let denom: PackedQM31 = elements.combine(&row.out);
            writer.write_frac(-PackedQM31::one() * row.mults, denom);
        });
        col_gen.finalize_col();
        logup_gen.finalize_last()
    }

    #[test]
    fn direct_simd_trace_matches_scalar_rows_across_permutation_boundaries() {
        let n_rows = 2 * N_LANES;
        let mut values: Vec<QM31> = (0..(3 * n_rows + 1))
            .map(|index| {
                let index = u32::try_from(index).unwrap();
                QM31::from_u32_unchecked(index, index + 100, index + 200, index + 300)
            })
            .collect();
        values[0] = QM31::zero();

        // Include a boundary in the middle of each SIMD row, as well as
        // entirely regular or entirely permutation traces.
        for first_permutation_row in [0, 2, N_LANES - 2, N_LANES, N_LANES + 2, n_rows - 2, n_rows] {
            let mut in0: Vec<_> = (0..n_rows).map(|row| u32::try_from(row).unwrap()).collect();
            let mut in1: Vec<_> =
                (n_rows..2 * n_rows).map(|row| u32::try_from(row).unwrap()).collect();
            let mut out: Vec<_> =
                (2 * n_rows..3 * n_rows).map(|row| u32::try_from(row).unwrap()).collect();
            let multiplicities: Vec<_> =
                (0..n_rows).map(|row| u32::try_from(row % 5).unwrap()).collect();
            for row in first_permutation_row..n_rows {
                in0[row] = 0;
                if (row - first_permutation_row).is_multiple_of(2) {
                    // The first row writes to a virtual permutation wire.
                    out[row] = u32::try_from(values.len() + row).unwrap();
                } else {
                    // The second row reads the very same virtual wire. This
                    // one-element permutation must also preserve its value.
                    in1[row] = out[row - 1];
                    out[row] = in1[row - 1];
                }
            }
            for row in (first_permutation_row..n_rows).step_by(2) {
                assert_eq!(out[row], in1[row + 1]);
                assert_eq!(in1[row], out[row + 1]);
            }
            let generator = Qm31OpsTraceGenerator { first_permutation_row };
            let reference = extract_component_inputs(&in0, &in1, &out, &values, &generator);
            let inputs = LookupInputs {
                context_values: (&values).into(),
                addresses: [&in0, &in1, &out],
                multiplicities: &multiplicities,
                first_permutation_row,
            };
            let trace = write_trace_simd(&values, [&in0, &in1, &out], first_permutation_row);

            let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
            let (reference_interaction, reference_sum) = reference_interaction(&inputs, &elements);
            for threads in [1, 2] {
                let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
                let (interaction, sum) = pool.install(|| {
                    write_interaction_trace_from_inputs(n_rows.ilog2(), &inputs, &elements)
                });
                assert_eq!(sum, reference_sum, "claimed sum, boundary {first_permutation_row}");
                assert_eq!(interaction.len(), reference_interaction.len());
                for (actual, expected) in interaction.iter().zip(&reference_interaction) {
                    assert_eq!(actual.domain, expected.domain);
                    assert_eq!(actual.values.as_slice(), expected.values.as_slice());
                }
            }

            for row in 0..n_rows {
                let expected: [M31; N_TRACE_COLUMNS] =
                    std::array::from_fn(|column| reference[row][column / 4][column % 4]);
                assert_eq!(
                    trace.row_at(row),
                    expected,
                    "trace row {row}, boundary {first_permutation_row}"
                );
                let packed = row / N_LANES;
                let lane = row % N_LANES;
                let lookup = inputs.row(packed);
                for (input, addresses, lookup_column) in
                    [(0, &in0, &lookup.in_0), (1, &in1, &lookup.in_1), (2, &out, &lookup.out)]
                {
                    assert_eq!(lookup_column[0].to_array()[lane], M31::from(378353459));
                    assert_eq!(lookup_column[1].to_array()[lane], M31::from(addresses[row]));
                    for coordinate in 0..4 {
                        assert_eq!(
                            lookup_column[coordinate + 2].to_array()[lane],
                            reference[row][input][coordinate],
                            "lookup row {row}, boundary {first_permutation_row}"
                        );
                    }
                }
                assert_eq!(lookup.mults.to_array()[lane], M31::from(multiplicities[row]));
            }
        }
    }

    #[test]
    fn scalar_reference_rejects_inconsistent_or_unpaired_rows() {
        let values = [QM31::zero()];
        let unpaired = Qm31OpsTraceGenerator { first_permutation_row: 0 };
        assert!(
            std::panic::catch_unwind(|| {
                extract_component_inputs(&[0], &[0], &[0], &values, &unpaired)
            })
            .is_err()
        );
        let mismatch = Qm31OpsTraceGenerator { first_permutation_row: 1 };
        assert!(
            std::panic::catch_unwind(|| {
                extract_component_inputs(&[0], &[], &[0], &values, &mismatch)
            })
            .is_err()
        );

        // A padded SIMD trace has an even row count, so an odd first
        // permutation row would leave a malformed, unpaired permutation.
        let padded = [0_u32; N_LANES * 2];
        assert!(
            std::panic::catch_unwind(|| {
                assert_input_layout(&padded, &padded, &padded, N_LANES - 1)
            })
            .is_err()
        );

        let values = [QM31::zero()];
        let inputs = LookupInputs {
            context_values: (&values).into(),
            addresses: [&padded, &padded, &padded],
            multiplicities: &padded[..N_LANES],
            first_permutation_row: padded.len(),
        };
        assert!(std::panic::catch_unwind(|| inputs.assert_layout(padded.len().ilog2())).is_err());
        let inputs = LookupInputs { multiplicities: &padded, ..inputs };
        assert!(
            std::panic::catch_unwind(|| inputs.assert_layout(padded.len().ilog2() + 1)).is_err()
        );
        let invalid = [1_u32; N_LANES];
        assert!(
            std::panic::catch_unwind(|| {
                write_trace_simd(&values, [&invalid, &invalid, &invalid], N_LANES)
            })
            .is_err()
        );
    }

    #[test]
    fn lookup_recomputes_witness_and_virtual_wire_address_independently() {
        let values = [QM31::zero(), QM31::from(7_u32), QM31::from(9_u32)];
        let in0 = [0_u32; N_LANES];
        let mut in1 = [0_u32; N_LANES];
        let mut out = [0_u32; N_LANES];
        let mults = [1_u32; N_LANES];
        in1[0] = 1;
        // A virtual permutation wire, not a witness index.
        out[0] = u32::try_from(values.len()).unwrap();
        in1[1] = out[0];
        out[1] = 1;
        let original = LookupInputs {
            context_values: (&values).into(),
            addresses: [&in0, &in1, &out],
            multiplicities: &mults,
            first_permutation_row: 0,
        };
        let original_row = original.row(0);

        let mut changed_out = out;
        changed_out[0] += 1;
        let changed_address = LookupInputs { addresses: [&in0, &in1, &changed_out], ..original };
        let changed_address_row = changed_address.row(0);
        assert_ne!(original_row.out[1].to_array()[0], changed_address_row.out[1].to_array()[0]);
        for coordinate in 2..6 {
            assert_eq!(
                original_row.out[coordinate].to_array()[0],
                changed_address_row.out[coordinate].to_array()[0]
            );
        }
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (_, original_sum) =
            write_interaction_trace_from_inputs(N_LANES.ilog2(), &original, &elements);
        let (_, changed_sum) =
            write_interaction_trace_from_inputs(N_LANES.ilog2(), &changed_address, &elements);
        assert_ne!(original_sum, changed_sum, "a changed virtual wire must change the lookup sum");

        let mut changed_in1 = in1;
        changed_in1[0] = 2;
        let changed_witness = LookupInputs { addresses: [&in0, &changed_in1, &out], ..original };
        let changed_witness_row = changed_witness.row(0);
        assert_ne!(original_row.out[2].to_array()[0], changed_witness_row.out[2].to_array()[0]);
        assert_eq!(original_row.out[1].to_array()[0], changed_witness_row.out[1].to_array()[0]);
    }

    #[test]
    fn scalar_reference_handles_an_odd_unpadded_boundary() {
        let values = [QM31::zero(), QM31::from(7_u32), QM31::from(9_u32)];
        let generator = Qm31OpsTraceGenerator { first_permutation_row: 1 };
        let reference = extract_component_inputs(
            &[0, 0, 0],
            &[1, 1, u32::try_from(values.len()).unwrap()],
            &[2, u32::try_from(values.len()).unwrap(), 2],
            &values,
            &generator,
        );
        assert_eq!(reference[0], [values[0], values[1], values[2]].map(QM31::to_m31_array));
        assert_eq!(reference[1], [values[0], values[1], values[1]].map(QM31::to_m31_array));
        assert_eq!(reference[2], [values[0], values[2], values[2]].map(QM31::to_m31_array));
    }
}
