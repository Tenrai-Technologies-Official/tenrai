#![allow(unused_parens)]
#![allow(clippy::too_many_arguments)]
use std::fmt;
use std::path::Path;
use std::sync::Arc;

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

use crate::circuit_air::components::triple_xor::{Claim, InteractionClaim, N_TRACE_COLUMNS};
use crate::witness::components::prelude::*;
use crate::witness::components::verify_bitwise_xor_8;

pub type InputType = [UInt32; 4];
pub type PackedInputType = [PackedUInt32; 4];

const TRIPLE_XOR_SECURE_TRACE_COLUMNS: usize = 5;
const _: () = assert!(N_TRACE_COLUMNS == TRIPLE_XOR_SECURE_TRACE_COLUMNS * 4);

const PERSISTENT_TRIPLE_XOR_COLUMN_NAMES: [&str; 5] = [
    "triple_xor_input_addr_0",
    "triple_xor_input_addr_1",
    "triple_xor_input_addr_2",
    "triple_xor_output_addr",
    "triple_xor_multiplicity",
];

#[derive(Debug)]
pub(crate) enum PersistentTripleXorPageTraceError {
    Cache(PersistentPreprocessedCacheError),
    Store(TransactionInteractionStoreError),
}

impl fmt::Display for PersistentTripleXorPageTraceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Store(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PersistentTripleXorPageTraceError {}

impl From<PersistentPreprocessedCacheError> for PersistentTripleXorPageTraceError {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}

impl From<TransactionInteractionStoreError> for PersistentTripleXorPageTraceError {
    fn from(error: TransactionInteractionStoreError) -> Self {
        Self::Store(error)
    }
}

enum PersistentTripleXorPackedRowsError<E> {
    Cache(PersistentPreprocessedCacheError),
    Visitor(E),
}

struct PersistentTripleXorLayout {
    log_size: u32,
    n_rows: usize,
    columns: [PreProcessedColumnId; 5],
}

fn persistent_triple_xor_layout(
    cache: &PersistentPreprocessedCircuit,
) -> Result<PersistentTripleXorLayout, PersistentPreprocessedCacheError> {
    let columns =
        PERSISTENT_TRIPLE_XOR_COLUMN_NAMES.map(|id| PreProcessedColumnId { id: id.to_owned() });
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
            "triple-xor persistent columns have an invalid logical length",
        ));
    }
    for id in &columns[1..] {
        if column_len(id)? != n_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "triple-xor persistent columns have different logical lengths",
            ));
        }
    }
    Ok(PersistentTripleXorLayout { log_size: n_rows.ilog2(), n_rows, columns })
}

/// Streams the five static Triple-XOR columns in canonical lockstep. Values
/// passed to the callback are provisional until the verified cache visitor
/// completes the whole group.
fn try_visit_persistent_triple_xor_packed_rows<E>(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentTripleXorLayout,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; 5]) -> Result<(), E>,
) -> Result<(), PersistentTripleXorPackedRowsError<E>> {
    let mut expected_offset = 0;
    let mut pending = [[0_u32; N_LANES]; 5];
    let mut pending_len = 0;
    let mut packed_row = 0;
    cache
        .try_visit_verified_dense_m31_group(layout.columns.each_ref(), |offset, columns| {
            if offset != expected_offset {
                return Err(PersistentTripleXorPackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "triple-xor persistent stream has a gap or overlap",
                    ),
                ));
            }
            if columns.iter().any(|column| column.len() != columns[0].len()) {
                return Err(PersistentTripleXorPackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "triple-xor persistent stream has different segment lengths",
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
                visit(packed_row, pending).map_err(PersistentTripleXorPackedRowsError::Visitor)?;
                packed_row += 1;
                pending_len = 0;
            }
            expected_offset = expected_offset.checked_add(columns[0].len()).ok_or(
                PersistentTripleXorPackedRowsError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "triple-xor persistent stream length overflows",
                    ),
                ),
            )?;
            Ok(())
        })
        .map_err(|error| match error {
            PersistentPreprocessedGroupVisitError::Cache(error) => {
                PersistentTripleXorPackedRowsError::Cache(error)
            }
            PersistentPreprocessedGroupVisitError::Visitor(error) => error,
        })?;
    if expected_offset != layout.n_rows || pending_len != 0 || packed_row != layout.n_rows / N_LANES
    {
        return Err(PersistentTripleXorPackedRowsError::Cache(
            PersistentPreprocessedCacheError::InvalidFormat(
                "triple-xor persistent stream did not fill the expected trace shape",
            ),
        ));
    }
    Ok(())
}

fn persistent_triple_xor_input(
    addresses: &[[u32; N_LANES]; 5],
    context_values: &ValuesView<'_>,
) -> Result<PackedInputType, PersistentPreprocessedCacheError> {
    for &address in addresses[..4].iter().flatten() {
        if address_index(address) >= context_values.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "triple-xor persistent address stream contains an out-of-bounds address",
            ));
        }
    }
    Ok(std::array::from_fn(|input| {
        PackedUInt32::from_limbs(std::array::from_fn(|limb| {
            PackedM31::from_array(std::array::from_fn(|lane| {
                context_values[address_index(addresses[input][lane])].to_m31_array()[limb]
            }))
        }))
    }))
}

/// Retrieves the component's inputs from the context values, using the addresses provided in the
/// preprocessed trace.
pub fn extract_component_inputs<'a>(
    input_addr_col_0: &[u32],
    input_addr_col_1: &[u32],
    input_addr_col_2: &[u32],
    output_addr_col: &[u32],
    context_values: impl Into<ValuesView<'a>>,
) -> Vec<InputType> {
    let context_values = context_values.into();
    let n_rows = input_addr_col_0.len();
    assert_eq!(n_rows, input_addr_col_1.len());
    assert_eq!(n_rows, input_addr_col_2.len());
    assert_eq!(n_rows, output_addr_col.len());

    (
        input_addr_col_0.par_iter(),
        input_addr_col_1.par_iter(),
        input_addr_col_2.par_iter(),
        output_addr_col.par_iter(),
    )
        .into_par_iter()
        .map(|(&addr_0, &addr_1, &addr_2, &out_addr)| {
            let qm31_in_addr_0 = context_values[address_index(addr_0)].to_m31_array();
            let qm31_in_addr_1 = context_values[address_index(addr_1)].to_m31_array();
            let qm31_in_addr_2 = context_values[address_index(addr_2)].to_m31_array();
            let qm31_out_addr = context_values[address_index(out_addr)].to_m31_array();
            [
                UInt32::from(qm31_in_addr_0[0].0 | (qm31_in_addr_0[1].0 << 16)),
                UInt32::from(qm31_in_addr_1[0].0 | (qm31_in_addr_1[1].0 << 16)),
                UInt32::from(qm31_in_addr_2[0].0 | (qm31_in_addr_2[1].0 << 16)),
                UInt32::from(qm31_out_addr[0].0 | (qm31_out_addr[1].0 << 16)),
            ]
        })
        .collect()
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct SubComponentInputs {
    verify_bitwise_xor_8: [Vec<verify_bitwise_xor_8::PackedInputType>; 8],
}

fn triple_xor_trace_coordinates(
    triple_xor_input: PackedInputType,
) -> ([PackedM31; N_TRACE_COLUMNS], [[PackedM31; 3]; 8]) {
    let m31_256 = PackedM31::broadcast(M31::from(256));
    let uint16_8 = PackedUInt16::broadcast(UInt16::from(8));
    let mut coordinates = [PackedM31::broadcast(M31::zero()); N_TRACE_COLUMNS];

    coordinates[0] = triple_xor_input[0].low().as_m31();
    coordinates[1] = triple_xor_input[0].high().as_m31();
    coordinates[2] = triple_xor_input[1].low().as_m31();
    coordinates[3] = triple_xor_input[1].high().as_m31();
    coordinates[4] = triple_xor_input[2].low().as_m31();
    coordinates[5] = triple_xor_input[2].high().as_m31();
    coordinates[6] = triple_xor_input[3].low().as_m31();
    coordinates[7] = triple_xor_input[3].high().as_m31();

    coordinates[8] = (triple_xor_input[0].low() >> uint16_8).as_m31();
    coordinates[9] = (triple_xor_input[0].high() >> uint16_8).as_m31();
    coordinates[10] = (triple_xor_input[1].low() >> uint16_8).as_m31();
    coordinates[11] = (triple_xor_input[1].high() >> uint16_8).as_m31();
    coordinates[12] = (triple_xor_input[2].low() >> uint16_8).as_m31();
    coordinates[13] = (triple_xor_input[2].high() >> uint16_8).as_m31();
    coordinates[14] = (triple_xor_input[3].low() >> uint16_8).as_m31();
    coordinates[15] = (triple_xor_input[3].high() >> uint16_8).as_m31();

    let a0_low = coordinates[0] - coordinates[8] * m31_256;
    let a1_low = coordinates[1] - coordinates[9] * m31_256;
    let b0_low = coordinates[2] - coordinates[10] * m31_256;
    let b1_low = coordinates[3] - coordinates[11] * m31_256;
    let c0_low = coordinates[4] - coordinates[12] * m31_256;
    let c1_low = coordinates[5] - coordinates[13] * m31_256;
    let out0_low = coordinates[6] - coordinates[14] * m31_256;
    let out1_low = coordinates[7] - coordinates[15] * m31_256;

    coordinates[16] = (PackedUInt16::from_m31(a0_low) ^ PackedUInt16::from_m31(b0_low)).as_m31();
    coordinates[17] =
        (PackedUInt16::from_m31(coordinates[8]) ^ PackedUInt16::from_m31(coordinates[10])).as_m31();
    coordinates[18] = (PackedUInt16::from_m31(a1_low) ^ PackedUInt16::from_m31(b1_low)).as_m31();
    coordinates[19] =
        (PackedUInt16::from_m31(coordinates[9]) ^ PackedUInt16::from_m31(coordinates[11])).as_m31();

    (
        coordinates,
        [
            [a0_low, b0_low, coordinates[16]],
            [coordinates[8], coordinates[10], coordinates[17]],
            [a1_low, b1_low, coordinates[18]],
            [coordinates[9], coordinates[11], coordinates[19]],
            [coordinates[16], c0_low, out0_low],
            [coordinates[17], coordinates[12], coordinates[14]],
            [coordinates[18], c1_low, out1_low],
            [coordinates[19], coordinates[13], coordinates[15]],
        ],
    )
}

fn triple_xor_lookup_terms(
    addresses: &[[u32; N_LANES]; 5],
    coordinates: &[PackedM31; N_TRACE_COLUMNS],
) -> ([[PackedM31; 4]; 8], [[PackedM31; 4]; 4], PackedM31) {
    let relation_xor = PackedM31::broadcast(M31::from(112558620));
    let relation_gate = PackedM31::broadcast(M31::from(378353459));
    let m31_256 = PackedM31::broadcast(M31::from(256));
    let a0_low = coordinates[0] - coordinates[8] * m31_256;
    let a1_low = coordinates[1] - coordinates[9] * m31_256;
    let b0_low = coordinates[2] - coordinates[10] * m31_256;
    let b1_low = coordinates[3] - coordinates[11] * m31_256;
    let c0_low = coordinates[4] - coordinates[12] * m31_256;
    let c1_low = coordinates[5] - coordinates[13] * m31_256;
    let out0_low = coordinates[6] - coordinates[14] * m31_256;
    let out1_low = coordinates[7] - coordinates[15] * m31_256;
    (
        [
            [relation_xor, a0_low, b0_low, coordinates[16]],
            [relation_xor, coordinates[8], coordinates[10], coordinates[17]],
            [relation_xor, a1_low, b1_low, coordinates[18]],
            [relation_xor, coordinates[9], coordinates[11], coordinates[19]],
            [relation_xor, coordinates[16], c0_low, out0_low],
            [relation_xor, coordinates[17], coordinates[12], coordinates[14]],
            [relation_xor, coordinates[18], c1_low, out1_low],
            [relation_xor, coordinates[19], coordinates[13], coordinates[15]],
        ],
        [
            [
                relation_gate,
                PackedM31::from_array(addresses[0].map(M31::from)),
                coordinates[0],
                coordinates[1],
            ],
            [
                relation_gate,
                PackedM31::from_array(addresses[1].map(M31::from)),
                coordinates[2],
                coordinates[3],
            ],
            [
                relation_gate,
                PackedM31::from_array(addresses[2].map(M31::from)),
                coordinates[4],
                coordinates[5],
            ],
            [
                relation_gate,
                PackedM31::from_array(addresses[3].map(M31::from)),
                coordinates[6],
                coordinates[7],
            ],
        ],
        PackedM31::from_array(addresses[4].map(M31::from)),
    )
}

pub fn write_trace<'a>(
    context_values: impl Into<ValuesView<'a>>,
    preprocessed_trace: &PreProcessedTrace,
    verify_bitwise_xor_8_state: &verify_bitwise_xor_8::ClaimGenerator,
) -> (ComponentTrace<N_TRACE_COLUMNS>, Claim, InteractionClaimGenerator) {
    let input_addr_col_0 = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "triple_xor_input_addr_0".to_owned() });
    let input_addr_col_1 = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "triple_xor_input_addr_1".to_owned() });
    let input_addr_col_2 = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "triple_xor_input_addr_2".to_owned() });
    let output_addr_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "triple_xor_output_addr".to_owned() });
    let multiplicity_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "triple_xor_multiplicity".to_owned() });

    let inputs = extract_component_inputs(
        input_addr_col_0,
        input_addr_col_1,
        input_addr_col_2,
        output_addr_col,
        context_values,
    );

    let n_rows = inputs.len();
    assert_ne!(n_rows, 0);
    let size = std::cmp::max(n_rows.next_power_of_two(), N_LANES);
    let log_size = size.ilog2();

    let packed_inputs = pack_values(&inputs);

    let preprocessed_columns =
        [input_addr_col_0, input_addr_col_1, input_addr_col_2, output_addr_col, multiplicity_col]
            .into_iter()
            .map(|col| Col::<SimdBackend, M31>::from_iter(col.iter().map(|&x| M31::from(x))).data)
            .collect_vec();

    let (trace, lookup_data, sub_component_inputs) =
        write_trace_simd(packed_inputs, preprocessed_columns);
    for inputs in sub_component_inputs.verify_bitwise_xor_8 {
        verify_bitwise_xor_8_state.add_packed_inputs(&inputs, 0);
    }

    (trace, Claim { log_size }, InteractionClaimGenerator { log_size, lookup_data })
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

    let M31_112558620 = PackedM31::broadcast(M31::from(112558620));
    let M31_256 = PackedM31::broadcast(M31::from(256));
    let M31_378353459 = PackedM31::broadcast(M31::from(378353459));
    let UInt16_8 = PackedUInt16::broadcast(UInt16::from(8));

    let [
        triple_xor_input_addr_0,
        triple_xor_input_addr_1,
        triple_xor_input_addr_2,
        triple_xor_output_addr,
        mults,
    ]: [Vec<PackedM31>; 5] = preprocessed_columns.try_into().unwrap();

    (
        trace.par_iter_mut(),
        lookup_data.par_iter_mut(),
        sub_component_inputs.par_iter_mut(),
        inputs.into_par_iter(),
    )
        .into_par_iter()
        .enumerate()
        .for_each(|(row_index, (row, lookup_data, sub_component_inputs, triple_xor_input))| {
            let triple_xor_input_addr_0 = triple_xor_input_addr_0[row_index];
            let triple_xor_input_addr_1 = triple_xor_input_addr_1[row_index];
            let triple_xor_input_addr_2 = triple_xor_input_addr_2[row_index];
            let triple_xor_output_addr = triple_xor_output_addr[row_index];

            let input_a_limb_0_col0 = triple_xor_input[0].low().as_m31();
            *row[0] = input_a_limb_0_col0;
            let input_a_limb_1_col1 = triple_xor_input[0].high().as_m31();
            *row[1] = input_a_limb_1_col1;
            let input_b_limb_0_col2 = triple_xor_input[1].low().as_m31();
            *row[2] = input_b_limb_0_col2;
            let input_b_limb_1_col3 = triple_xor_input[1].high().as_m31();
            *row[3] = input_b_limb_1_col3;
            let input_c_limb_0_col4 = triple_xor_input[2].low().as_m31();
            *row[4] = input_c_limb_0_col4;
            let input_c_limb_1_col5 = triple_xor_input[2].high().as_m31();
            *row[5] = input_c_limb_1_col5;
            let input_a_xor_b_xor_c_limb_0_col6 = triple_xor_input[3].low().as_m31();
            *row[6] = input_a_xor_b_xor_c_limb_0_col6;
            let input_a_xor_b_xor_c_limb_1_col7 = triple_xor_input[3].high().as_m31();
            *row[7] = input_a_xor_b_xor_c_limb_1_col7;

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_0 = (triple_xor_input[0].low() >> (UInt16_8));
            let ms_8_bits_col8 = ms_8_bits_tmp_b1429_0.as_m31();
            *row[8] = ms_8_bits_col8;
            let split_16_low_part_size_8_output_tmp_b1429_1 =
                [((input_a_limb_0_col0) - ((ms_8_bits_col8) * (M31_256))), ms_8_bits_col8];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_2 = (triple_xor_input[0].high() >> (UInt16_8));
            let ms_8_bits_col9 = ms_8_bits_tmp_b1429_2.as_m31();
            *row[9] = ms_8_bits_col9;
            let split_16_low_part_size_8_output_tmp_b1429_3 =
                [((input_a_limb_1_col1) - ((ms_8_bits_col9) * (M31_256))), ms_8_bits_col9];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_4 = (triple_xor_input[1].low() >> (UInt16_8));
            let ms_8_bits_col10 = ms_8_bits_tmp_b1429_4.as_m31();
            *row[10] = ms_8_bits_col10;
            let split_16_low_part_size_8_output_tmp_b1429_5 =
                [((input_b_limb_0_col2) - ((ms_8_bits_col10) * (M31_256))), ms_8_bits_col10];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_6 = (triple_xor_input[1].high() >> (UInt16_8));
            let ms_8_bits_col11 = ms_8_bits_tmp_b1429_6.as_m31();
            *row[11] = ms_8_bits_col11;
            let split_16_low_part_size_8_output_tmp_b1429_7 =
                [((input_b_limb_1_col3) - ((ms_8_bits_col11) * (M31_256))), ms_8_bits_col11];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_8 = (triple_xor_input[2].low() >> (UInt16_8));
            let ms_8_bits_col12 = ms_8_bits_tmp_b1429_8.as_m31();
            *row[12] = ms_8_bits_col12;
            let split_16_low_part_size_8_output_tmp_b1429_9 =
                [((input_c_limb_0_col4) - ((ms_8_bits_col12) * (M31_256))), ms_8_bits_col12];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_10 = (triple_xor_input[2].high() >> (UInt16_8));
            let ms_8_bits_col13 = ms_8_bits_tmp_b1429_10.as_m31();
            *row[13] = ms_8_bits_col13;
            let split_16_low_part_size_8_output_tmp_b1429_11 =
                [((input_c_limb_1_col5) - ((ms_8_bits_col13) * (M31_256))), ms_8_bits_col13];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_12 = (triple_xor_input[3].low() >> (UInt16_8));
            let ms_8_bits_col14 = ms_8_bits_tmp_b1429_12.as_m31();
            *row[14] = ms_8_bits_col14;
            let split_16_low_part_size_8_output_tmp_b1429_13 = [
                ((input_a_xor_b_xor_c_limb_0_col6) - ((ms_8_bits_col14) * (M31_256))),
                ms_8_bits_col14,
            ];

            // Split 16 Low Part Size 8.

            let ms_8_bits_tmp_b1429_14 = (triple_xor_input[3].high() >> (UInt16_8));
            let ms_8_bits_col15 = ms_8_bits_tmp_b1429_14.as_m31();
            *row[15] = ms_8_bits_col15;
            let split_16_low_part_size_8_output_tmp_b1429_15 = [
                ((input_a_xor_b_xor_c_limb_1_col7) - ((ms_8_bits_col15) * (M31_256))),
                ms_8_bits_col15,
            ];

            // Bitwise Xor Num Bits 8.

            let xor_tmp_b1429_16 =
                ((PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_b1429_1[0]))
                    ^ (PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_b1429_5[0])));
            let xor_col16 = xor_tmp_b1429_16.as_m31();
            *row[16] = xor_col16;
            *sub_component_inputs.verify_bitwise_xor_8[0] = [
                split_16_low_part_size_8_output_tmp_b1429_1[0],
                split_16_low_part_size_8_output_tmp_b1429_5[0],
                xor_col16,
            ];
            *lookup_data.verify_bitwise_xor_8_0 = [
                M31_112558620,
                split_16_low_part_size_8_output_tmp_b1429_1[0],
                split_16_low_part_size_8_output_tmp_b1429_5[0],
                xor_col16,
            ];

            // Bitwise Xor Num Bits 8.

            let xor_tmp_b1429_18 = ((PackedUInt16::from_m31(ms_8_bits_col8))
                ^ (PackedUInt16::from_m31(ms_8_bits_col10)));
            let xor_col17 = xor_tmp_b1429_18.as_m31();
            *row[17] = xor_col17;
            *sub_component_inputs.verify_bitwise_xor_8[1] =
                [ms_8_bits_col8, ms_8_bits_col10, xor_col17];
            *lookup_data.verify_bitwise_xor_8_1 =
                [M31_112558620, ms_8_bits_col8, ms_8_bits_col10, xor_col17];

            // Bitwise Xor Num Bits 8.

            let xor_tmp_b1429_20 =
                ((PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_b1429_3[0]))
                    ^ (PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_b1429_7[0])));
            let xor_col18 = xor_tmp_b1429_20.as_m31();
            *row[18] = xor_col18;
            *sub_component_inputs.verify_bitwise_xor_8[2] = [
                split_16_low_part_size_8_output_tmp_b1429_3[0],
                split_16_low_part_size_8_output_tmp_b1429_7[0],
                xor_col18,
            ];
            *lookup_data.verify_bitwise_xor_8_2 = [
                M31_112558620,
                split_16_low_part_size_8_output_tmp_b1429_3[0],
                split_16_low_part_size_8_output_tmp_b1429_7[0],
                xor_col18,
            ];

            // Bitwise Xor Num Bits 8.

            let xor_tmp_b1429_22 = ((PackedUInt16::from_m31(ms_8_bits_col9))
                ^ (PackedUInt16::from_m31(ms_8_bits_col11)));
            let xor_col19 = xor_tmp_b1429_22.as_m31();
            *row[19] = xor_col19;
            *sub_component_inputs.verify_bitwise_xor_8[3] =
                [ms_8_bits_col9, ms_8_bits_col11, xor_col19];
            *lookup_data.verify_bitwise_xor_8_3 =
                [M31_112558620, ms_8_bits_col9, ms_8_bits_col11, xor_col19];

            *sub_component_inputs.verify_bitwise_xor_8[4] = [
                xor_col16,
                split_16_low_part_size_8_output_tmp_b1429_9[0],
                split_16_low_part_size_8_output_tmp_b1429_13[0],
            ];
            *lookup_data.verify_bitwise_xor_8_4 = [
                M31_112558620,
                xor_col16,
                split_16_low_part_size_8_output_tmp_b1429_9[0],
                split_16_low_part_size_8_output_tmp_b1429_13[0],
            ];
            *sub_component_inputs.verify_bitwise_xor_8[5] =
                [xor_col17, ms_8_bits_col12, ms_8_bits_col14];
            *lookup_data.verify_bitwise_xor_8_5 =
                [M31_112558620, xor_col17, ms_8_bits_col12, ms_8_bits_col14];
            *sub_component_inputs.verify_bitwise_xor_8[6] = [
                xor_col18,
                split_16_low_part_size_8_output_tmp_b1429_11[0],
                split_16_low_part_size_8_output_tmp_b1429_15[0],
            ];
            *lookup_data.verify_bitwise_xor_8_6 = [
                M31_112558620,
                xor_col18,
                split_16_low_part_size_8_output_tmp_b1429_11[0],
                split_16_low_part_size_8_output_tmp_b1429_15[0],
            ];
            *sub_component_inputs.verify_bitwise_xor_8[7] =
                [xor_col19, ms_8_bits_col13, ms_8_bits_col15];
            *lookup_data.verify_bitwise_xor_8_7 =
                [M31_112558620, xor_col19, ms_8_bits_col13, ms_8_bits_col15];

            *lookup_data.gate_0 =
                [M31_378353459, triple_xor_input_addr_0, input_a_limb_0_col0, input_a_limb_1_col1];
            *lookup_data.gate_1 =
                [M31_378353459, triple_xor_input_addr_1, input_b_limb_0_col2, input_b_limb_1_col3];
            *lookup_data.gate_2 =
                [M31_378353459, triple_xor_input_addr_2, input_c_limb_0_col4, input_c_limb_1_col5];
            *lookup_data.gate_3 = [
                M31_378353459,
                triple_xor_output_addr,
                input_a_xor_b_xor_c_limb_0_col6,
                input_a_xor_b_xor_c_limb_1_col7,
            ];
            *lookup_data.mults_0 = mults[row_index];
        });
    (trace, lookup_data, sub_component_inputs)
}

fn flush_private_triple_xor_trace_page(
    writers: &mut [TransactionPrivateInteractionColumnWriter; TRIPLE_XOR_SECURE_TRACE_COLUMNS],
    pages: &mut [Vec<SecureField>; TRIPLE_XOR_SECURE_TRACE_COLUMNS],
) -> Result<(), TransactionInteractionStoreError> {
    let rows = pages[0].len();
    if rows == 0 || pages.iter().any(|page| page.len() != rows) {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "triple-xor private trace pages have inconsistent row counts",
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

/// Emits the unchanged twenty Triple-XOR base coordinates to five private
/// secure-field columns. The output contains no context-value reference and
/// cannot be published until the verified source scan completes.
pub(crate) fn write_trace_pages_from_persistent_columns(
    context_values: ValuesView<'_>,
    cache: &PersistentPreprocessedCircuit,
    verify_bitwise_xor_8_state: &verify_bitwise_xor_8::ClaimGenerator,
    destination: impl AsRef<Path>,
    nonsecret_context: TransactionInteractionStoreContext,
    page_values: usize,
) -> Result<(TransactionPrivateInteractionStore, Claim), PersistentTripleXorPageTraceError> {
    let layout = persistent_triple_xor_layout(cache)?;
    if page_values == 0 {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "triple-xor private base page size is zero",
        )
        .into());
    }
    let store_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: TRIPLE_XOR_SECURE_TRACE_COLUMNS,
        page_values,
    };
    let mut store_writer = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        nonsecret_context,
        store_layout,
    )?;
    let mut pages: [Vec<SecureField>; TRIPLE_XOR_SECURE_TRACE_COLUMNS] =
        std::array::from_fn(|_| Vec::with_capacity(page_values));
    let mut source_error = None;
    let write_result =
        store_writer.write_column_group::<TRIPLE_XOR_SECURE_TRACE_COLUMNS>(|writers| {
            let visit_result = try_visit_persistent_triple_xor_packed_rows(
                cache,
                &layout,
                |_, addresses| -> Result<(), PersistentTripleXorPageTraceError> {
                    let input = persistent_triple_xor_input(&addresses, &context_values)?;
                    let (coordinates, xor_inputs) = triple_xor_trace_coordinates(input);
                    verify_bitwise_xor_8_state.add_packed_inputs(&xor_inputs, 0);
                    let lanes = coordinates.map(|coordinate| coordinate.to_array());
                    for lane in 0..N_LANES {
                        for wire in 0..TRIPLE_XOR_SECURE_TRACE_COLUMNS {
                            pages[wire].push(SecureField::from_m31_array(std::array::from_fn(
                                |coordinate| lanes[wire * 4 + coordinate][lane],
                            )));
                        }
                        if pages[0].len() == page_values {
                            flush_private_triple_xor_trace_page(writers, &mut pages)?;
                        }
                    }
                    Ok(())
                },
            );
            match visit_result {
                Ok(()) => {}
                Err(PersistentTripleXorPackedRowsError::Cache(error)) => {
                    source_error = Some(PersistentTripleXorPageTraceError::Cache(error));
                    return Err(TransactionInteractionStoreError::InvalidFormat(
                        "triple-xor persistent source failed while writing private trace pages",
                    ));
                }
                Err(PersistentTripleXorPackedRowsError::Visitor(error)) => {
                    source_error = Some(error);
                    return Err(TransactionInteractionStoreError::InvalidFormat(
                        "triple-xor private trace visitor failed",
                    ));
                }
            }
            if pages.iter().any(|page| page.len() != pages[0].len()) {
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "triple-xor private trace pages have inconsistent row counts",
                ));
            }
            if !pages[0].is_empty() {
                flush_private_triple_xor_trace_page(writers, &mut pages)?;
            }
            Ok(())
        });
    if let Some(error) = source_error {
        return Err(error);
    }
    write_result?;
    Ok((store_writer.finish()?, Claim { log_size: layout.log_size }))
}

/// Replays only verified static addresses and already-written private base
/// pages after lookup challenges are available.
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
    ) -> Result<Self, PersistentTripleXorPageTraceError> {
        let layout = persistent_triple_xor_layout(cache)?;
        if layout.log_size != log_size
            || base.metadata().row_count != layout.n_rows
            || base.metadata().column_count != TRIPLE_XOR_SECURE_TRACE_COLUMNS
            || base.metadata().page_values != transaction_private_logup_page_values(log_size)?
        {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "triple-xor private lookup base differs from the cache and SIMD page layout",
            )
            .into());
        }
        if !base.is_bound_to_context(nonsecret_context) {
            return Err(TransactionInteractionStoreError::ContextMismatch.into());
        }
        Ok(Self { cache, base, log_size, nonsecret_context })
    }
}

/// Reconstructs the six canonical Triple-XOR LogUp columns without retaining
/// native polynomials. The fifth column remains private output while the
/// sixth uses the existing coset-order prefix writer.
pub(crate) fn write_interaction_trace_pages(
    log_size: u32,
    generator: PagedLookupGenerator<'_>,
    common_lookup_elements: &relations::CommonLookupElements,
    destination: impl AsRef<Path>,
    scratch: impl AsRef<Path>,
    page_values: usize,
    budget: TransactionPrivateLogupStoreBudget,
) -> Result<(TransactionPrivateInteractionStore, ClaimedSum), PersistentTripleXorPageTraceError> {
    let layout = persistent_triple_xor_layout(generator.cache)?;
    if generator.log_size != log_size
        || layout.log_size != log_size
        || page_values != transaction_private_logup_page_values(log_size)?
    {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "triple-xor interaction layout differs from its base trace",
        )
        .into());
    }
    let raw_layout = TransactionInteractionStoreLayout {
        row_count: layout.n_rows,
        column_count: 1,
        page_values,
    };
    let output_layout = TransactionInteractionStoreLayout { column_count: 6, ..raw_layout };
    let raw_bytes = raw_layout.encoded_size_bytes()?;
    let prefix_bytes = transaction_private_logup_prefix_scratch_bytes(log_size)?;
    if raw_bytes.checked_add(prefix_bytes).is_none_or(|bytes| bytes > budget.maximum_scratch_bytes)
        || output_layout.encoded_size_bytes()? > budget.maximum_final_bytes
    {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "triple-xor interaction exceeds its explicit SSD budget",
        )
        .into());
    }
    let mut output = TransactionPrivateInteractionStoreWriter::begin(
        destination,
        generator.nonsecret_context,
        output_layout,
    )?;
    let mut raw = TransactionPrivateInteractionStoreWriter::begin_for_same_context(
        scratch.as_ref().join("triple-xor-raw"),
        &output,
        raw_layout,
    )?;
    let mut numerator: [Vec<PackedQM31>; 6] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut denominator: [Vec<PackedQM31>; 6] =
        std::array::from_fn(|_| Vec::with_capacity(page_values / N_LANES));
    let mut base_pages: [Vec<SecureField>; TRIPLE_XOR_SECURE_TRACE_COLUMNS] =
        std::array::from_fn(|_| Vec::new());
    let mut replay_error = None;
    let write_result = output.write_column_group::<5>(|writers| {
        raw.write_column(0, |raw_writer| {
            let result = try_visit_persistent_triple_xor_packed_rows(
                generator.cache,
                &layout,
                |packed_row, addresses| -> Result<(), PersistentTripleXorPageTraceError> {
                    let scalar_row = packed_row * N_LANES;
                    let offset = scalar_row % page_values;
                    let page = scalar_row / page_values;
                    if offset == 0 {
                        for (wire, values) in base_pages.iter_mut().enumerate() {
                            *values = generator.base.read_page(wire, page)?;
                            if values.len() != page_values {
                                return Err(TransactionInteractionStoreError::InvalidFormat(
                                    "triple-xor private base page has the wrong size",
                                )
                                .into());
                            }
                        }
                    }
                    if offset.checked_add(N_LANES).is_none_or(|end| end > page_values) {
                        return Err(TransactionInteractionStoreError::InvalidFormat(
                            "triple-xor private page is not SIMD aligned",
                        )
                        .into());
                    }
                    let coordinates = std::array::from_fn(|coordinate| {
                        PackedQM31::from_array(
                            base_pages[coordinate / 4][offset..offset + N_LANES]
                                .try_into()
                                .expect("triple-xor SIMD base page alignment"),
                        )
                        .into_packed_m31s()[coordinate % 4]
                    });
                    let (xor_terms, gates, multiplicity) =
                        triple_xor_lookup_terms(&addresses, &coordinates);
                    for term in 0..4 {
                        let first: PackedQM31 =
                            common_lookup_elements.combine(&xor_terms[term * 2]);
                        let second: PackedQM31 =
                            common_lookup_elements.combine(&xor_terms[term * 2 + 1]);
                        numerator[term].push(first + second);
                        denominator[term].push(first * second);
                    }
                    let first: PackedQM31 = common_lookup_elements.combine(&gates[0]);
                    let second: PackedQM31 = common_lookup_elements.combine(&gates[1]);
                    numerator[4].push(first + second);
                    denominator[4].push(first * second);
                    let first: PackedQM31 = common_lookup_elements.combine(&gates[2]);
                    let second: PackedQM31 = common_lookup_elements.combine(&gates[3]);
                    numerator[5].push(second - first * multiplicity);
                    denominator[5].push(first * second);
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
                        let third = accumulate_transaction_private_logup_page(
                            log_size,
                            page * page_values,
                            &numerator[2],
                            &denominator[2],
                            Some(&second),
                        )?;
                        let fourth = accumulate_transaction_private_logup_page(
                            log_size,
                            page * page_values,
                            &numerator[3],
                            &denominator[3],
                            Some(&third),
                        )?;
                        let fifth = accumulate_transaction_private_logup_page(
                            log_size,
                            page * page_values,
                            &numerator[4],
                            &denominator[4],
                            Some(&fourth),
                        )?;
                        let sixth = accumulate_transaction_private_logup_page(
                            log_size,
                            page * page_values,
                            &numerator[5],
                            &denominator[5],
                            Some(&fifth),
                        )?;
                        writers[0].write_page(&first)?;
                        writers[1].write_page(&second)?;
                        writers[2].write_page(&third)?;
                        writers[3].write_page(&fourth)?;
                        writers[4].write_page(&fifth)?;
                        raw_writer.write_page(&sixth)?;
                        for values in numerator.iter_mut().chain(denominator.iter_mut()) {
                            values.clear();
                        }
                    }
                    Ok(())
                },
            );
            if let Err(error) = result {
                replay_error = Some(match error {
                    PersistentTripleXorPackedRowsError::Cache(error) => {
                        PersistentTripleXorPageTraceError::Cache(error)
                    }
                    PersistentTripleXorPackedRowsError::Visitor(error) => error,
                });
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "triple-xor interaction source verification failed",
                ));
            }
            if numerator.iter().chain(&denominator).any(|values| !values.is_empty()) {
                return Err(TransactionInteractionStoreError::InvalidFormat(
                    "triple-xor interaction ended with a partial SIMD page",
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
        5,
        log_size,
        &raw_column,
        scratch.as_ref().join("triple-xor-prefix"),
        budget.maximum_scratch_bytes - raw_bytes,
    )?;
    Ok((output.finish()?, claimed_sum))
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct LookupData {
    gate_0: Vec<[PackedM31; 4]>,
    gate_1: Vec<[PackedM31; 4]>,
    gate_2: Vec<[PackedM31; 4]>,
    gate_3: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_2: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_3: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_4: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_5: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_6: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_7: Vec<[PackedM31; 4]>,
    mults_0: Vec<PackedM31>,
}

pub struct InteractionClaimGenerator {
    log_size: u32,
    lookup_data: LookupData,
}
impl InteractionClaimGenerator {
    pub fn write_interaction_trace(
        self,
        common_lookup_elements: &relations::CommonLookupElements,
    ) -> (Vec<CircleEvaluation<SimdBackend, M31, BitReversedOrder>>, InteractionClaim) {
        let mut logup_gen = unsafe { LogupTraceGenerator::uninitialized(self.log_size) };

        // Sum logup terms in pairs.
        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.verify_bitwise_xor_8_0,
            &self.lookup_data.verify_bitwise_xor_8_1,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.verify_bitwise_xor_8_2,
            &self.lookup_data.verify_bitwise_xor_8_3,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.verify_bitwise_xor_8_4,
            &self.lookup_data.verify_bitwise_xor_8_5,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.verify_bitwise_xor_8_6,
            &self.lookup_data.verify_bitwise_xor_8_7,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &self.lookup_data.gate_0, &self.lookup_data.gate_1)
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.gate_2,
            &self.lookup_data.gate_3,
            &self.lookup_data.mults_0,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1, &mults_0)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom1 - denom0 * mults_0, denom0 * denom1);
            });
        col_gen.finalize_col();

        let (trace, claimed_sum) = logup_gen.finalize_last();

        (trace, InteractionClaim { claimed_sum })
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use circuit_common::preprocessed::{PersistentPreprocessedCircuit, PreprocessedCircuit};
    use circuits::blake::triple_xor as circuit_triple_xor;
    use circuits::context::{Context, FinalizedContext};
    use circuits::wrappers::U32Wrapper;
    use stwo::core::channel::Blake2sChannel;

    use super::*;

    fn triple_xor_context() -> Context<QM31> {
        let mut context = Context::<QM31>::new(1);
        let a0 = U32Wrapper::const_u32(&mut context, 0);
        let b0 = U32Wrapper::const_u32(&mut context, 0);
        let c0 = U32Wrapper::const_u32(&mut context, 0);
        let _ = circuit_triple_xor(&mut context, a0, b0, c0);
        let a1 = U32Wrapper::const_u32(&mut context, u32::MAX);
        let b1 = U32Wrapper::const_u32(&mut context, 0x8000_0000);
        let c1 = U32Wrapper::const_u32(&mut context, 0x7fff_ffff);
        let _ = circuit_triple_xor(&mut context, a1, b1, c1);
        let a2 = U32Wrapper::const_u32(&mut context, 0x0001_0000);
        let b2 = U32Wrapper::const_u32(&mut context, 0xffff_0000);
        let c2 = U32Wrapper::const_u32(&mut context, 0x1234_5678);
        let output = circuit_triple_xor(&mut context, a2, b2, c2);
        context.set_outputs(&[*output.raw()]);
        context
    }

    fn private_page_test_directory(label: &str) -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("triple-xor-private-page-tests");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new().prefix(label).tempdir_in(root).unwrap()
    }

    fn persistent_column_path(cache: &PersistentPreprocessedCircuit, id: &str) -> PathBuf {
        let index = cache
            .metadata()
            .columns
            .iter()
            .position(|column| column.id.id == id)
            .expect("persistent test cache contains the requested Triple-XOR column");
        cache.root().join(format!("column-{index:06}.bin"))
    }

    fn fixture(
        label: &str,
    ) -> (
        tempfile::TempDir,
        FinalizedContext<QM31>,
        PreprocessedCircuit,
        PersistentPreprocessedCircuit,
    ) {
        let mut assignment = triple_xor_context().finalize(false);
        assignment.validate_circuit();
        let cache_assignment = triple_xor_context().finalize(false);
        cache_assignment.validate_circuit();
        let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
        let directory = private_page_test_directory(label);
        let path = directory.path().join("static");
        let binding = b"circuit-prover/triple-xor-paged-pages/v1";
        let digest = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            cache_assignment,
            &path,
            binding,
        )
        .unwrap()
        .metadata()
        .content_digest;
        let cache = PersistentPreprocessedCircuit::open_verified(&path, binding, &digest).unwrap();
        (directory, assignment, preprocessed, cache)
    }

    fn interaction_budget(log_size: u32) -> TransactionPrivateLogupStoreBudget {
        let page_values = transaction_private_logup_page_values(log_size).unwrap();
        let raw = TransactionInteractionStoreLayout {
            row_count: 1 << log_size,
            column_count: 1,
            page_values,
        }
        .encoded_size_bytes()
        .unwrap();
        let output = TransactionInteractionStoreLayout {
            row_count: 1 << log_size,
            column_count: 6,
            page_values,
        }
        .encoded_size_bytes()
        .unwrap();
        TransactionPrivateLogupStoreBudget {
            maximum_scratch_bytes: raw
                + transaction_private_logup_prefix_scratch_bytes(log_size).unwrap(),
            maximum_final_bytes: output,
        }
    }

    #[test]
    fn paged_triple_xor_base_and_interaction_match_resident_u32_edges() {
        let (directory, assignment, preprocessed, cache) = fixture("parity-");
        let resident_state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        let (expected_trace, expected_claim, resident_lookup) = write_trace(
            assignment.values(),
            preprocessed.preprocessed_trace.as_ref(),
            &resident_state,
        );
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let (expected_interaction, expected_interaction_claim) =
            resident_lookup.write_interaction_trace(&elements);
        let page_values = transaction_private_logup_page_values(expected_claim.log_size).unwrap();
        let page_state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        let (base, claim) = write_trace_pages_from_persistent_columns(
            assignment.values().into(),
            &cache,
            &page_state,
            directory.path().join("base"),
            [0x61; 32],
            page_values,
        )
        .unwrap();
        assert_eq!(claim.log_size, expected_claim.log_size);
        assert_eq!(base.metadata().column_count, TRIPLE_XOR_SECURE_TRACE_COLUMNS);
        assert_eq!(base.metadata().row_count, 1_usize << expected_claim.log_size);
        for wire in 0..TRIPLE_XOR_SECURE_TRACE_COLUMNS {
            for row in 0..base.metadata().row_count {
                let page = base.read_page(wire, row / page_values).unwrap();
                let expected = SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    expected_trace.row_at(row)[wire * 4 + coordinate]
                }));
                assert_eq!(page[row % page_values], expected, "base wire {wire}, row {row}");
            }
        }
        let generator =
            PagedLookupGenerator::new(&cache, Arc::new(base), claim.log_size, [0x61; 32]).unwrap();
        let (interaction, claimed_sum) = write_interaction_trace_pages(
            claim.log_size,
            generator,
            &elements,
            directory.path().join("interaction"),
            directory.path().join("scratch"),
            page_values,
            interaction_budget(claim.log_size),
        )
        .unwrap();
        assert_eq!(claimed_sum, expected_interaction_claim.claimed_sum);
        assert_eq!(interaction.metadata().column_count, 6);
        for wire in 0..6 {
            for row in 0..interaction.metadata().row_count {
                let page = interaction.read_page(wire, row / page_values).unwrap();
                assert_eq!(
                    page[row % page_values].to_m31_array(),
                    std::array::from_fn(|coordinate| {
                        expected_interaction[wire * 4 + coordinate].values.as_slice()[row]
                    }),
                    "interaction wire {wire}, row {row}",
                );
            }
        }
        interaction.remove().unwrap();
    }

    #[test]
    fn paged_triple_xor_base_preserves_partial_page_boundaries() {
        let (directory, assignment, preprocessed, cache) = fixture("boundary-");
        let resident_state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        let (expected_trace, expected_claim, _) = write_trace(
            assignment.values(),
            preprocessed.preprocessed_trace.as_ref(),
            &resident_state,
        );
        let page_state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        let page_values = 7;
        let (base, claim) = write_trace_pages_from_persistent_columns(
            assignment.values().into(),
            &cache,
            &page_state,
            directory.path().join("base"),
            [0x62; 32],
            page_values,
        )
        .unwrap();
        assert_eq!(claim.log_size, expected_claim.log_size);
        assert!(base.page_count(0).unwrap() > 1);
        for wire in 0..TRIPLE_XOR_SECURE_TRACE_COLUMNS {
            for row in 0..base.metadata().row_count {
                let page = base.read_page(wire, row / page_values).unwrap();
                assert_eq!(
                    page[row % page_values].to_m31_array(),
                    std::array::from_fn(|coordinate| {
                        expected_trace.row_at(row)[wire * 4 + coordinate]
                    }),
                    "base wire {wire}, row {row}",
                );
            }
        }
        base.remove().unwrap();
    }

    #[test]
    fn paged_triple_xor_rejects_context_budget_and_late_cache_corruption() {
        let (directory, assignment, preprocessed, cache) = fixture("reject-");
        let state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        let log_size = persistent_triple_xor_layout(&cache).unwrap().log_size;
        let page_values = transaction_private_logup_page_values(log_size).unwrap();
        let (base, claim) = write_trace_pages_from_persistent_columns(
            assignment.values().into(),
            &cache,
            &state,
            directory.path().join("base"),
            [0x63; 32],
            page_values,
        )
        .unwrap();
        let base = Arc::new(base);
        assert!(matches!(
            PagedLookupGenerator::new(&cache, Arc::clone(&base), claim.log_size, [0x64; 32]),
            Err(PersistentTripleXorPageTraceError::Store(
                TransactionInteractionStoreError::ContextMismatch
            ))
        ));
        let elements = relations::CommonLookupElements::draw(&mut Blake2sChannel::default());
        let mut budget = interaction_budget(claim.log_size);
        budget.maximum_final_bytes -= 1;
        let rejected = directory.path().join("budget-rejected");
        assert!(matches!(
            write_interaction_trace_pages(
                claim.log_size,
                PagedLookupGenerator::new(&cache, Arc::clone(&base), claim.log_size, [0x63; 32])
                    .unwrap(),
                &elements,
                &rejected,
                directory.path().join("scratch"),
                page_values,
                budget,
            ),
            Err(PersistentTripleXorPageTraceError::Store(
                TransactionInteractionStoreError::InvalidLayout(_)
            ))
        ));
        assert!(!rejected.exists());

        let corrupt = persistent_column_path(&cache, "triple_xor_multiplicity");
        let mut bytes = std::fs::read(&corrupt).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(corrupt, bytes).unwrap();
        let interaction_destination = directory.path().join("corrupt-interaction");
        assert!(
            write_interaction_trace_pages(
                claim.log_size,
                PagedLookupGenerator::new(&cache, Arc::clone(&base), claim.log_size, [0x63; 32])
                    .unwrap(),
                &elements,
                &interaction_destination,
                directory.path().join("corrupt-scratch"),
                page_values,
                interaction_budget(claim.log_size),
            )
            .is_err()
        );
        assert!(!interaction_destination.exists());
        drop(base);
        let late_destination = directory.path().join("late-corrupt");
        let late_state =
            verify_bitwise_xor_8::ClaimGenerator::new(Arc::clone(&preprocessed.preprocessed_trace));
        assert!(matches!(
            write_trace_pages_from_persistent_columns(
                assignment.values().into(),
                &cache,
                &late_state,
                &late_destination,
                [0x63; 32],
                page_values,
            ),
            Err(PersistentTripleXorPageTraceError::Cache(_))
        ));
        assert!(!late_destination.exists());
    }
}
