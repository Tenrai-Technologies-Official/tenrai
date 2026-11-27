#![allow(unused_parens)]
#![allow(clippy::too_many_arguments)]
use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit,
    PersistentPreprocessedGroupVisitError,
};

use crate::circuit_air::components::blake_g_gate::{Claim, InteractionClaim, N_TRACE_COLUMNS};
use crate::witness::components::prelude::*;
use crate::witness::components::{
    verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_8, verify_bitwise_xor_9,
    verify_bitwise_xor_12,
};

pub type InputType = [UInt32; 10];
pub type PackedInputType = [PackedUInt32; 10];

const PERSISTENT_BLAKE_G_COLUMN_NAMES: [&str; 11] = [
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

const PERSISTENT_REPLAY_PACKED_ROWS: usize = 1024;

struct PersistentBlakeGGateLayout {
    log_size: u32,
    n_rows: usize,
    columns: [PreProcessedColumnId; 11],
}

fn persistent_blake_g_gate_layout(
    cache: &PersistentPreprocessedCircuit,
) -> Result<PersistentBlakeGGateLayout, PersistentPreprocessedCacheError> {
    let columns =
        PERSISTENT_BLAKE_G_COLUMN_NAMES.map(|id| PreProcessedColumnId { id: id.to_owned() });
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
            "Blake G persistent columns have an invalid logical length",
        ));
    }
    for id in &columns[1..] {
        if column_len(id)? != n_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent columns have different logical lengths",
            ));
        }
    }
    Ok(PersistentBlakeGGateLayout { log_size: n_rows.ilog2(), n_rows, columns })
}

/// Streams all public Blake-G address columns in canonical lockstep. Each
/// packed row remains provisional until every source payload has passed its
/// digest check; callers must discard derived witness data on error.
fn visit_persistent_blake_g_packed_rows(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentBlakeGGateLayout,
    mut visit: impl FnMut(usize, [[u32; N_LANES]; 11]) -> Result<(), PersistentPreprocessedCacheError>,
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut expected_offset = 0;
    let mut pending = [[0_u32; N_LANES]; 11];
    let mut pending_len = 0;
    let mut packed_row = 0;
    cache
        .try_visit_verified_segmented_m31_group(layout.columns.each_ref(), |offset, columns| {
            if offset != expected_offset {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "Blake G persistent stream has a gap or overlap",
                ));
            }
            if columns.iter().any(|column| column.len() != columns[0].len()) {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "Blake G persistent stream has different segment lengths",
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
                visit(packed_row, pending)?;
                packed_row += 1;
                pending_len = 0;
            }
            expected_offset = expected_offset.checked_add(columns[0].len()).ok_or(
                PersistentPreprocessedCacheError::InvalidFormat(
                    "Blake G persistent stream length overflows",
                ),
            )?;
            Ok(())
        })
        .map_err(|error| match error {
            PersistentPreprocessedGroupVisitError::Cache(error)
            | PersistentPreprocessedGroupVisitError::Visitor(error) => error,
        })?;
    if expected_offset != layout.n_rows || pending_len != 0 || packed_row != layout.n_rows / N_LANES
    {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent stream did not fill the expected trace shape",
        ));
    }
    Ok(())
}

fn persistent_blake_g_inputs(
    addresses: &[[u32; N_LANES]; 11],
    context_values: &ValuesView<'_>,
) -> Result<PackedInputType, PersistentPreprocessedCacheError> {
    for &address in addresses[..10].iter().flatten() {
        if address_index(address) >= context_values.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent address stream contains an out-of-bounds address",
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

/// Streams canonical packed rows in bounded cache chunks. Derived data is
/// provisional until the complete source stream passes verification.
fn visit_persistent_blake_g_packed_chunks(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentBlakeGGateLayout,
    mut visit: impl FnMut(
        usize,
        &[[[u32; N_LANES]; 11]],
    ) -> Result<(), PersistentPreprocessedCacheError>,
) -> Result<(), PersistentPreprocessedCacheError> {
    let packed_rows = layout.n_rows / N_LANES;
    let chunk_rows = packed_rows.min(PERSISTENT_REPLAY_PACKED_ROWS);
    if chunk_rows == 0 || !chunk_rows.is_power_of_two() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent stream has an invalid packed chunk length",
        ));
    }

    let mut rows = Vec::<[[u32; N_LANES]; 11]>::with_capacity(chunk_rows);
    let mut next_row = 0;
    let mut flush = |rows: &mut Vec<[[u32; N_LANES]; 11]>, offset: usize| {
        if rows.is_empty() {
            return Ok(());
        }
        if !rows.len().is_power_of_two() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent stream ended on a non-power-of-two chunk",
            ));
        }
        visit(offset, rows)?;
        rows.clear();
        Ok(())
    };

    visit_persistent_blake_g_packed_rows(cache, layout, |packed_row, addresses| {
        if packed_row != next_row + rows.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent stream packed rows are not contiguous",
            ));
        }
        rows.push(addresses);
        if rows.len() == chunk_rows {
            flush(&mut rows, next_row)?;
            next_row = next_row.checked_add(chunk_rows).ok_or(
                PersistentPreprocessedCacheError::InvalidFormat(
                    "Blake G persistent stream packed row count overflows",
                ),
            )?;
        }
        Ok(())
    })?;
    flush(&mut rows, next_row)?;
    if next_row != packed_rows {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent stream did not fill the expected packed trace",
        ));
    }
    Ok(())
}

/// Replays Blake-G arithmetic in bounded public-cache chunks.
fn visit_persistent_blake_g_lookup_chunks(
    cache: &PersistentPreprocessedCircuit,
    layout: &PersistentBlakeGGateLayout,
    context_values: &ValuesView<'_>,
    mut visit: impl FnMut(usize, LookupData) -> Result<(), PersistentPreprocessedCacheError>,
) -> Result<(), PersistentPreprocessedCacheError> {
    visit_persistent_blake_g_packed_chunks(cache, layout, |offset, rows| {
        let inputs = rows
            .iter()
            .map(|addresses| persistent_blake_g_inputs(addresses, context_values))
            .collect::<Result<Vec<_>, _>>()?;
        let preprocessed_columns: [Vec<PackedM31>; 11] = std::array::from_fn(|column| {
            rows.iter()
                .map(|addresses| PackedM31::from_array(addresses[column].map(M31::from)))
                .collect()
        });
        let (_trace, lookup_data, _sub_component_inputs) =
            write_trace_simd(inputs, preprocessed_columns.into());
        visit(offset, lookup_data)
    })
}

/// Retrieves the component's inputs from the context values, using the addresses provided in the
/// preprocessed trace.
#[allow(clippy::too_many_arguments)]
pub fn extract_component_inputs<'a>(
    input_addr_a: &[u32],
    input_addr_b: &[u32],
    input_addr_c: &[u32],
    input_addr_d: &[u32],
    input_addr_f0: &[u32],
    input_addr_f1: &[u32],
    output_addr_a: &[u32],
    output_addr_b: &[u32],
    output_addr_c: &[u32],
    output_addr_d: &[u32],
    context_values: impl Into<ValuesView<'a>>,
) -> Vec<InputType> {
    let context_values = context_values.into();
    let n_rows = input_addr_a.len();
    assert_eq!(n_rows, input_addr_b.len());
    assert_eq!(n_rows, input_addr_c.len());
    assert_eq!(n_rows, input_addr_d.len());
    assert_eq!(n_rows, input_addr_f0.len());
    assert_eq!(n_rows, input_addr_f1.len());
    assert_eq!(n_rows, output_addr_a.len());
    assert_eq!(n_rows, output_addr_b.len());
    assert_eq!(n_rows, output_addr_c.len());
    assert_eq!(n_rows, output_addr_d.len());

    (
        input_addr_a.par_iter(),
        input_addr_b.par_iter(),
        input_addr_c.par_iter(),
        input_addr_d.par_iter(),
        input_addr_f0.par_iter(),
        input_addr_f1.par_iter(),
        output_addr_a.par_iter(),
        output_addr_b.par_iter(),
        output_addr_c.par_iter(),
        output_addr_d.par_iter(),
    )
        .into_par_iter()
        .map(
            |(
                &addr_a,
                &addr_b,
                &addr_c,
                &addr_d,
                &addr_f0,
                &addr_f1,
                &out_addr_a,
                &out_addr_b,
                &out_addr_c,
                &out_addr_d,
            )| {
                let qm31_in_addr_a = context_values[address_index(addr_a)].to_m31_array();
                let qm31_in_addr_b = context_values[address_index(addr_b)].to_m31_array();
                let qm31_in_addr_c = context_values[address_index(addr_c)].to_m31_array();
                let qm31_in_addr_d = context_values[address_index(addr_d)].to_m31_array();
                let qm31_in_addr_f0 = context_values[address_index(addr_f0)].to_m31_array();
                let qm31_in_addr_f1 = context_values[address_index(addr_f1)].to_m31_array();
                let qm31_out_addr_a = context_values[address_index(out_addr_a)].to_m31_array();
                let qm31_out_addr_b = context_values[address_index(out_addr_b)].to_m31_array();
                let qm31_out_addr_c = context_values[address_index(out_addr_c)].to_m31_array();
                let qm31_out_addr_d = context_values[address_index(out_addr_d)].to_m31_array();
                [
                    UInt32::from(qm31_in_addr_a[0].0 | (qm31_in_addr_a[1].0 << 16)),
                    UInt32::from(qm31_in_addr_b[0].0 | (qm31_in_addr_b[1].0 << 16)),
                    UInt32::from(qm31_in_addr_c[0].0 | (qm31_in_addr_c[1].0 << 16)),
                    UInt32::from(qm31_in_addr_d[0].0 | (qm31_in_addr_d[1].0 << 16)),
                    UInt32::from(qm31_in_addr_f0[0].0 | (qm31_in_addr_f0[1].0 << 16)),
                    UInt32::from(qm31_in_addr_f1[0].0 | (qm31_in_addr_f1[1].0 << 16)),
                    UInt32::from(qm31_out_addr_a[0].0 | (qm31_out_addr_a[1].0 << 16)),
                    UInt32::from(qm31_out_addr_b[0].0 | (qm31_out_addr_b[1].0 << 16)),
                    UInt32::from(qm31_out_addr_c[0].0 | (qm31_out_addr_c[1].0 << 16)),
                    UInt32::from(qm31_out_addr_d[0].0 | (qm31_out_addr_d[1].0 << 16)),
                ]
            },
        )
        .collect()
}

pub fn write_trace<'a>(
    context_values: impl Into<ValuesView<'a>>,
    preprocessed_trace: &PreProcessedTrace,
    verify_bitwise_xor_8_state: &verify_bitwise_xor_8::ClaimGenerator,
    verify_bitwise_xor_12_state: &verify_bitwise_xor_12::ClaimGenerator,
    verify_bitwise_xor_4_state: &verify_bitwise_xor_4::ClaimGenerator,
    verify_bitwise_xor_9_state: &verify_bitwise_xor_9::ClaimGenerator,
    verify_bitwise_xor_7_state: &verify_bitwise_xor_7::ClaimGenerator,
) -> (ComponentTrace<N_TRACE_COLUMNS>, Claim, InteractionClaimGenerator) {
    let input_addr_a = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_a".to_owned() });
    let input_addr_b = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_b".to_owned() });
    let input_addr_c = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_c".to_owned() });
    let input_addr_d = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_d".to_owned() });
    let input_addr_f0 = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_f0".to_owned() });
    let input_addr_f1 = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_input_addr_f1".to_owned() });
    let output_addr_a = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_output_addr_a".to_owned() });
    let output_addr_b = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_output_addr_b".to_owned() });
    let output_addr_c = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_output_addr_c".to_owned() });
    let output_addr_d = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_output_addr_d".to_owned() });
    let multiplicity_col = preprocessed_trace
        .get_column(&PreProcessedColumnId { id: "blake_g_gate_multiplicity".to_owned() });

    let inputs = extract_component_inputs(
        input_addr_a,
        input_addr_b,
        input_addr_c,
        input_addr_d,
        input_addr_f0,
        input_addr_f1,
        output_addr_a,
        output_addr_b,
        output_addr_c,
        output_addr_d,
        context_values,
    );

    let n_rows = inputs.len();
    assert_ne!(n_rows, 0);
    let size = std::cmp::max(n_rows.next_power_of_two(), N_LANES);
    let log_size = size.ilog2();

    let packed_inputs = pack_values(&inputs);

    let preprocessed_columns = [
        input_addr_a,
        input_addr_b,
        input_addr_c,
        input_addr_d,
        input_addr_f0,
        input_addr_f1,
        output_addr_a,
        output_addr_b,
        output_addr_c,
        output_addr_d,
        multiplicity_col,
    ]
    .into_iter()
    .map(|col| Col::<SimdBackend, M31>::from_iter(col.iter().map(|&x| M31::from(x))).data)
    .collect_vec();

    let (trace, lookup_data, sub_component_inputs) =
        write_trace_simd(packed_inputs, preprocessed_columns);
    for inputs in sub_component_inputs.verify_bitwise_xor_8 {
        verify_bitwise_xor_8_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in sub_component_inputs.verify_bitwise_xor_8_b {
        verify_bitwise_xor_8_state.add_packed_inputs(&inputs, 1);
    }
    for inputs in sub_component_inputs.verify_bitwise_xor_12 {
        verify_bitwise_xor_12_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in sub_component_inputs.verify_bitwise_xor_4 {
        verify_bitwise_xor_4_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in sub_component_inputs.verify_bitwise_xor_9 {
        verify_bitwise_xor_9_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in sub_component_inputs.verify_bitwise_xor_7 {
        verify_bitwise_xor_7_state.add_packed_inputs(&inputs, 0);
    }

    (trace, Claim { log_size }, InteractionClaimGenerator { log_size, lookup_data })
}

/// Builds the Blake-G base trace from the verified static cache. It retains
/// only the witness-derived trace and a deferred replay generator; the eleven
/// static address columns are read in bounded pages and never materialized as
/// a `PreProcessedTrace`.
pub(crate) fn write_trace_from_persistent_columns<'a, 'cache>(
    context_values: impl Into<ValuesView<'a>>,
    cache: &'cache PersistentPreprocessedCircuit,
    verify_bitwise_xor_8_state: &verify_bitwise_xor_8::ClaimGenerator,
    verify_bitwise_xor_12_state: &verify_bitwise_xor_12::ClaimGenerator,
    verify_bitwise_xor_4_state: &verify_bitwise_xor_4::ClaimGenerator,
    verify_bitwise_xor_9_state: &verify_bitwise_xor_9::ClaimGenerator,
    verify_bitwise_xor_7_state: &verify_bitwise_xor_7::ClaimGenerator,
) -> Result<
    (ComponentTrace<N_TRACE_COLUMNS>, Claim, PersistentInteractionClaimGenerator<'a, 'cache>),
    PersistentPreprocessedCacheError,
> {
    let layout = persistent_blake_g_gate_layout(cache)?;
    let context_values = context_values.into();
    let packed_rows = layout.n_rows / N_LANES;
    let mut trace = ComponentTrace::<N_TRACE_COLUMNS>::zeroed(layout.log_size);
    let mut written_packed_rows = 0;

    visit_persistent_blake_g_packed_chunks(cache, &layout, |offset, rows| {
        if offset != written_packed_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent packed rows are not contiguous",
            ));
        }
        let inputs = rows
            .iter()
            .map(|addresses| persistent_blake_g_inputs(addresses, &context_values))
            .collect::<Result<Vec<_>, _>>()?;
        let preprocessed_columns: [Vec<PackedM31>; 11] = std::array::from_fn(|column| {
            rows.iter()
                .map(|addresses| PackedM31::from_array(addresses[column].map(M31::from)))
                .collect()
        });
        let (chunk_trace, _chunk_lookup_data, chunk_sub_component_inputs) =
            write_trace_simd(inputs, preprocessed_columns.into());
        let chunk_packed_rows = 1 << (chunk_trace.log_size() - LOG_N_LANES);
        let end = written_packed_rows.checked_add(chunk_packed_rows).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent packed row count overflows",
            ),
        )?;
        if end > packed_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "Blake G persistent stream has too many packed rows",
            ));
        }
        copy_component_trace_rows(&mut trace, written_packed_rows, chunk_trace)?;
        add_sub_component_inputs(
            chunk_sub_component_inputs,
            verify_bitwise_xor_8_state,
            verify_bitwise_xor_12_state,
            verify_bitwise_xor_4_state,
            verify_bitwise_xor_9_state,
            verify_bitwise_xor_7_state,
        );
        written_packed_rows = end;
        Ok(())
    })?;
    if written_packed_rows != packed_rows {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent stream did not fill the expected packed trace",
        ));
    }
    Ok((
        trace,
        Claim { log_size: layout.log_size },
        PersistentInteractionClaimGenerator { context_values, cache, log_size: layout.log_size },
    ))
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct SubComponentInputs {
    verify_bitwise_xor_8: [Vec<verify_bitwise_xor_8::PackedInputType>; 6],
    verify_bitwise_xor_8_b: [Vec<verify_bitwise_xor_8::PackedInputType>; 2],
    verify_bitwise_xor_12: [Vec<verify_bitwise_xor_12::PackedInputType>; 2],
    verify_bitwise_xor_4: [Vec<verify_bitwise_xor_4::PackedInputType>; 2],
    verify_bitwise_xor_9: [Vec<verify_bitwise_xor_9::PackedInputType>; 2],
    verify_bitwise_xor_7: [Vec<verify_bitwise_xor_7::PackedInputType>; 2],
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
    let M31_128 = PackedM31::broadcast(M31::from(128));
    let M31_16 = PackedM31::broadcast(M31::from(16));
    let M31_256 = PackedM31::broadcast(M31::from(256));
    let M31_378353459 = PackedM31::broadcast(M31::from(378353459));
    let M31_4096 = PackedM31::broadcast(M31::from(4096));
    let M31_45448144 = PackedM31::broadcast(M31::from(45448144));
    let M31_512 = PackedM31::broadcast(M31::from(512));
    let M31_521092554 = PackedM31::broadcast(M31::from(521092554));
    let M31_62225763 = PackedM31::broadcast(M31::from(62225763));
    let M31_648362599 = PackedM31::broadcast(M31::from(648362599));
    let M31_95781001 = PackedM31::broadcast(M31::from(95781001));
    let UInt16_12 = PackedUInt16::broadcast(UInt16::from(12));
    let UInt16_7 = PackedUInt16::broadcast(UInt16::from(7));
    let UInt16_8 = PackedUInt16::broadcast(UInt16::from(8));
    let UInt16_9 = PackedUInt16::broadcast(UInt16::from(9));
    let UInt32_0 = PackedUInt32::broadcast(UInt32::from(0));
    let [
        blake_g_gate_input_addr_a,
        blake_g_gate_input_addr_b,
        blake_g_gate_input_addr_c,
        blake_g_gate_input_addr_d,
        blake_g_gate_input_addr_f0,
        blake_g_gate_input_addr_f1,
        blake_g_gate_output_addr_a,
        blake_g_gate_output_addr_b,
        blake_g_gate_output_addr_c,
        blake_g_gate_output_addr_d,
        blake_g_gate_multiplicity,
    ]: [Vec<PackedM31>; 11] = preprocessed_columns.try_into().unwrap();

    (
        trace.par_iter_mut(),
        lookup_data.par_iter_mut(),
        sub_component_inputs.par_iter_mut(),
        inputs.into_par_iter(),
    )
        .into_par_iter()
        .enumerate()
        .for_each(
            |(row_index, (row, lookup_data, sub_component_inputs, blake_g_gate_input))| {
                let blake_g_gate_input_addr_a = blake_g_gate_input_addr_a[row_index];
                let blake_g_gate_input_addr_b = blake_g_gate_input_addr_b[row_index];
                let blake_g_gate_input_addr_c = blake_g_gate_input_addr_c[row_index];
                let blake_g_gate_input_addr_d = blake_g_gate_input_addr_d[row_index];
                let blake_g_gate_input_addr_f0 = blake_g_gate_input_addr_f0[row_index];
                let blake_g_gate_input_addr_f1 = blake_g_gate_input_addr_f1[row_index];
                let blake_g_gate_output_addr_a = blake_g_gate_output_addr_a[row_index];
                let blake_g_gate_output_addr_b = blake_g_gate_output_addr_b[row_index];
                let blake_g_gate_output_addr_c = blake_g_gate_output_addr_c[row_index];
                let blake_g_gate_output_addr_d = blake_g_gate_output_addr_d[row_index];
                let blake_g_gate_multiplicity = blake_g_gate_multiplicity[row_index];
                let input_a_limb_0_col0 = blake_g_gate_input[0].low().as_m31();
                *row[0] = input_a_limb_0_col0;
                let input_a_limb_1_col1 = blake_g_gate_input[0].high().as_m31();
                *row[1] = input_a_limb_1_col1;
                let input_b_limb_0_col2 = blake_g_gate_input[1].low().as_m31();
                *row[2] = input_b_limb_0_col2;
                let input_b_limb_1_col3 = blake_g_gate_input[1].high().as_m31();
                *row[3] = input_b_limb_1_col3;
                let input_c_limb_0_col4 = blake_g_gate_input[2].low().as_m31();
                *row[4] = input_c_limb_0_col4;
                let input_c_limb_1_col5 = blake_g_gate_input[2].high().as_m31();
                *row[5] = input_c_limb_1_col5;
                let input_d_limb_0_col6 = blake_g_gate_input[3].low().as_m31();
                *row[6] = input_d_limb_0_col6;
                let input_d_limb_1_col7 = blake_g_gate_input[3].high().as_m31();
                *row[7] = input_d_limb_1_col7;
                let input_f0_limb_0_col8 = blake_g_gate_input[4].low().as_m31();
                *row[8] = input_f0_limb_0_col8;
                let input_f0_limb_1_col9 = blake_g_gate_input[4].high().as_m31();
                *row[9] = input_f0_limb_1_col9;
                let input_f1_limb_0_col10 = blake_g_gate_input[5].low().as_m31();
                *row[10] = input_f1_limb_0_col10;
                let input_f1_limb_1_col11 = blake_g_gate_input[5].high().as_m31();
                *row[11] = input_f1_limb_1_col11;
                let input_a_tag_limb_0_col12 = blake_g_gate_input[6].low().as_m31();
                *row[12] = input_a_tag_limb_0_col12;
                let input_a_tag_limb_1_col13 = blake_g_gate_input[6].high().as_m31();
                *row[13] = input_a_tag_limb_1_col13;
                let input_b_tag_limb_0_col14 = blake_g_gate_input[7].low().as_m31();
                *row[14] = input_b_tag_limb_0_col14;
                let input_b_tag_limb_1_col15 = blake_g_gate_input[7].high().as_m31();
                *row[15] = input_b_tag_limb_1_col15;
                let input_c_tag_limb_0_col16 = blake_g_gate_input[8].low().as_m31();
                *row[16] = input_c_tag_limb_0_col16;
                let input_c_tag_limb_1_col17 = blake_g_gate_input[8].high().as_m31();
                *row[17] = input_c_tag_limb_1_col17;
                let input_d_tag_limb_0_col18 = blake_g_gate_input[9].low().as_m31();
                *row[18] = input_d_tag_limb_0_col18;
                let input_d_tag_limb_1_col19 = blake_g_gate_input[9].high().as_m31();
                *row[19] = input_d_tag_limb_1_col19;

                // Triple Sum 32.

                let triple_sum32_res_tmp_754f3_0 =
                    (((blake_g_gate_input[0]) + (blake_g_gate_input[1])) + (blake_g_gate_input[4]));
                let triple_sum32_res_limb_0_col20 = triple_sum32_res_tmp_754f3_0.low().as_m31();
                *row[20] = triple_sum32_res_limb_0_col20;
                let triple_sum32_res_limb_1_col21 = triple_sum32_res_tmp_754f3_0.high().as_m31();
                *row[21] = triple_sum32_res_limb_1_col21;
                let triple_sum_32_output_tmp_754f3_3 = triple_sum32_res_tmp_754f3_0;

                // Xor Rot 32 R 16.

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_4 =
                    ((triple_sum_32_output_tmp_754f3_3.low()) >> (UInt16_8));
                let ms_8_bits_col22 = ms_8_bits_tmp_754f3_4.as_m31();
                *row[22] = ms_8_bits_col22;
                let split_16_low_part_size_8_output_tmp_754f3_5 = [
                    ((triple_sum32_res_limb_0_col20) - ((ms_8_bits_col22) * (M31_256))),
                    ms_8_bits_col22,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_6 =
                    ((triple_sum_32_output_tmp_754f3_3.high()) >> (UInt16_8));
                let ms_8_bits_col23 = ms_8_bits_tmp_754f3_6.as_m31();
                *row[23] = ms_8_bits_col23;
                let split_16_low_part_size_8_output_tmp_754f3_7 = [
                    ((triple_sum32_res_limb_1_col21) - ((ms_8_bits_col23) * (M31_256))),
                    ms_8_bits_col23,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_8 = ((blake_g_gate_input[3].low()) >> (UInt16_8));
                let ms_8_bits_col24 = ms_8_bits_tmp_754f3_8.as_m31();
                *row[24] = ms_8_bits_col24;
                let split_16_low_part_size_8_output_tmp_754f3_9 =
                    [((input_d_limb_0_col6) - ((ms_8_bits_col24) * (M31_256))), ms_8_bits_col24];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_10 = ((blake_g_gate_input[3].high()) >> (UInt16_8));
                let ms_8_bits_col25 = ms_8_bits_tmp_754f3_10.as_m31();
                *row[25] = ms_8_bits_col25;
                let split_16_low_part_size_8_output_tmp_754f3_11 =
                    [((input_d_limb_1_col7) - ((ms_8_bits_col25) * (M31_256))), ms_8_bits_col25];

                // Bitwise Xor Num Bits 8.

                let xor_tmp_754f3_12 =
                    ((PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_754f3_5[0]))
                        ^ (PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_754f3_9[0])));
                let xor_col26 = xor_tmp_754f3_12.as_m31();
                *row[26] = xor_col26;
                *sub_component_inputs.verify_bitwise_xor_8[0] = [
                    split_16_low_part_size_8_output_tmp_754f3_5[0],
                    split_16_low_part_size_8_output_tmp_754f3_9[0],
                    xor_col26,
                ];
                *lookup_data.verify_bitwise_xor_8_0 = [
                    M31_112558620,
                    split_16_low_part_size_8_output_tmp_754f3_5[0],
                    split_16_low_part_size_8_output_tmp_754f3_9[0],
                    xor_col26,
                ];

                // Bitwise Xor Num Bits 8.

                let xor_tmp_754f3_14 = ((PackedUInt16::from_m31(ms_8_bits_col22))
                    ^ (PackedUInt16::from_m31(ms_8_bits_col24)));
                let xor_col27 = xor_tmp_754f3_14.as_m31();
                *row[27] = xor_col27;
                *sub_component_inputs.verify_bitwise_xor_8[1] =
                    [ms_8_bits_col22, ms_8_bits_col24, xor_col27];
                *lookup_data.verify_bitwise_xor_8_1 =
                    [M31_112558620, ms_8_bits_col22, ms_8_bits_col24, xor_col27];

                // Bitwise Xor Num Bits 8 B.

                let xor_tmp_754f3_16 =
                    ((PackedUInt16::from_m31(split_16_low_part_size_8_output_tmp_754f3_7[0]))
                        ^ (PackedUInt16::from_m31(
                            split_16_low_part_size_8_output_tmp_754f3_11[0],
                        )));
                let xor_col28 = xor_tmp_754f3_16.as_m31();
                *row[28] = xor_col28;
                *sub_component_inputs.verify_bitwise_xor_8_b[0] = [
                    split_16_low_part_size_8_output_tmp_754f3_7[0],
                    split_16_low_part_size_8_output_tmp_754f3_11[0],
                    xor_col28,
                ];
                *lookup_data.verify_bitwise_xor_8_b_0 = [
                    M31_521092554,
                    split_16_low_part_size_8_output_tmp_754f3_7[0],
                    split_16_low_part_size_8_output_tmp_754f3_11[0],
                    xor_col28,
                ];

                // Bitwise Xor Num Bits 8 B.

                let xor_tmp_754f3_18 = ((PackedUInt16::from_m31(ms_8_bits_col23))
                    ^ (PackedUInt16::from_m31(ms_8_bits_col25)));
                let xor_col29 = xor_tmp_754f3_18.as_m31();
                *row[29] = xor_col29;
                *sub_component_inputs.verify_bitwise_xor_8_b[1] =
                    [ms_8_bits_col23, ms_8_bits_col25, xor_col29];
                *lookup_data.verify_bitwise_xor_8_b_1 =
                    [M31_521092554, ms_8_bits_col23, ms_8_bits_col25, xor_col29];

                let xor_rot_16_output_tmp_754f3_20 = PackedUInt32::from_limbs([
                    ((xor_col28) + ((xor_col29) * (M31_256))),
                    ((xor_col26) + ((xor_col27) * (M31_256))),
                ]);
                let xor_rot_32_r_16_output_tmp_754f3_21 = xor_rot_16_output_tmp_754f3_20;

                // Triple Sum 32.

                let triple_sum32_res_tmp_754f3_22 = (((blake_g_gate_input[2])
                    + (xor_rot_32_r_16_output_tmp_754f3_21))
                    + (UInt32_0));
                let triple_sum32_res_limb_0_col30 = triple_sum32_res_tmp_754f3_22.low().as_m31();
                *row[30] = triple_sum32_res_limb_0_col30;
                let triple_sum32_res_limb_1_col31 = triple_sum32_res_tmp_754f3_22.high().as_m31();
                *row[31] = triple_sum32_res_limb_1_col31;
                let triple_sum_32_output_tmp_754f3_25 = triple_sum32_res_tmp_754f3_22;

                // Xor Rot 32 R 12.

                // Split 16 Low Part Size 12.

                let ms_4_bits_tmp_754f3_26 = ((blake_g_gate_input[1].low()) >> (UInt16_12));
                let ms_4_bits_col32 = ms_4_bits_tmp_754f3_26.as_m31();
                *row[32] = ms_4_bits_col32;
                let split_16_low_part_size_12_output_tmp_754f3_27 =
                    [((input_b_limb_0_col2) - ((ms_4_bits_col32) * (M31_4096))), ms_4_bits_col32];

                // Split 16 Low Part Size 12.

                let ms_4_bits_tmp_754f3_28 = ((blake_g_gate_input[1].high()) >> (UInt16_12));
                let ms_4_bits_col33 = ms_4_bits_tmp_754f3_28.as_m31();
                *row[33] = ms_4_bits_col33;
                let split_16_low_part_size_12_output_tmp_754f3_29 =
                    [((input_b_limb_1_col3) - ((ms_4_bits_col33) * (M31_4096))), ms_4_bits_col33];

                // Split 16 Low Part Size 12.

                let ms_4_bits_tmp_754f3_30 =
                    ((triple_sum_32_output_tmp_754f3_25.low()) >> (UInt16_12));
                let ms_4_bits_col34 = ms_4_bits_tmp_754f3_30.as_m31();
                *row[34] = ms_4_bits_col34;
                let split_16_low_part_size_12_output_tmp_754f3_31 = [
                    ((triple_sum32_res_limb_0_col30) - ((ms_4_bits_col34) * (M31_4096))),
                    ms_4_bits_col34,
                ];

                // Split 16 Low Part Size 12.

                let ms_4_bits_tmp_754f3_32 =
                    ((triple_sum_32_output_tmp_754f3_25.high()) >> (UInt16_12));
                let ms_4_bits_col35 = ms_4_bits_tmp_754f3_32.as_m31();
                *row[35] = ms_4_bits_col35;
                let split_16_low_part_size_12_output_tmp_754f3_33 = [
                    ((triple_sum32_res_limb_1_col31) - ((ms_4_bits_col35) * (M31_4096))),
                    ms_4_bits_col35,
                ];

                // Bitwise Xor Num Bits 12.

                let xor_tmp_754f3_34 =
                    ((PackedUInt16::from_m31(split_16_low_part_size_12_output_tmp_754f3_27[0]))
                        ^ (PackedUInt16::from_m31(
                            split_16_low_part_size_12_output_tmp_754f3_31[0],
                        )));
                let xor_col36 = xor_tmp_754f3_34.as_m31();
                *row[36] = xor_col36;
                *sub_component_inputs.verify_bitwise_xor_12[0] = [
                    split_16_low_part_size_12_output_tmp_754f3_27[0],
                    split_16_low_part_size_12_output_tmp_754f3_31[0],
                    xor_col36,
                ];
                *lookup_data.verify_bitwise_xor_12_0 = [
                    M31_648362599,
                    split_16_low_part_size_12_output_tmp_754f3_27[0],
                    split_16_low_part_size_12_output_tmp_754f3_31[0],
                    xor_col36,
                ];

                // Bitwise Xor Num Bits 4.

                let xor_tmp_754f3_36 = ((PackedUInt16::from_m31(ms_4_bits_col32))
                    ^ (PackedUInt16::from_m31(ms_4_bits_col34)));
                let xor_col37 = xor_tmp_754f3_36.as_m31();
                *row[37] = xor_col37;
                *sub_component_inputs.verify_bitwise_xor_4[0] =
                    [ms_4_bits_col32, ms_4_bits_col34, xor_col37];
                *lookup_data.verify_bitwise_xor_4_0 =
                    [M31_45448144, ms_4_bits_col32, ms_4_bits_col34, xor_col37];

                // Bitwise Xor Num Bits 12.

                let xor_tmp_754f3_38 =
                    ((PackedUInt16::from_m31(split_16_low_part_size_12_output_tmp_754f3_29[0]))
                        ^ (PackedUInt16::from_m31(
                            split_16_low_part_size_12_output_tmp_754f3_33[0],
                        )));
                let xor_col38 = xor_tmp_754f3_38.as_m31();
                *row[38] = xor_col38;
                *sub_component_inputs.verify_bitwise_xor_12[1] = [
                    split_16_low_part_size_12_output_tmp_754f3_29[0],
                    split_16_low_part_size_12_output_tmp_754f3_33[0],
                    xor_col38,
                ];
                *lookup_data.verify_bitwise_xor_12_1 = [
                    M31_648362599,
                    split_16_low_part_size_12_output_tmp_754f3_29[0],
                    split_16_low_part_size_12_output_tmp_754f3_33[0],
                    xor_col38,
                ];

                // Bitwise Xor Num Bits 4.

                let xor_tmp_754f3_40 = ((PackedUInt16::from_m31(ms_4_bits_col33))
                    ^ (PackedUInt16::from_m31(ms_4_bits_col35)));
                let xor_col39 = xor_tmp_754f3_40.as_m31();
                *row[39] = xor_col39;
                *sub_component_inputs.verify_bitwise_xor_4[1] =
                    [ms_4_bits_col33, ms_4_bits_col35, xor_col39];
                *lookup_data.verify_bitwise_xor_4_1 =
                    [M31_45448144, ms_4_bits_col33, ms_4_bits_col35, xor_col39];

                let xor_rot_12_output_tmp_754f3_42 = PackedUInt32::from_limbs([
                    ((xor_col37) + ((xor_col38) * (M31_16))),
                    ((xor_col39) + ((xor_col36) * (M31_16))),
                ]);
                let xor_rot_32_r_12_output_tmp_754f3_43 = xor_rot_12_output_tmp_754f3_42;

                // Verify Xor Rot 32 R 8.

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_46 = ((blake_g_gate_input[6].low()) >> (UInt16_8));
                let ms_8_bits_col40 = ms_8_bits_tmp_754f3_46.as_m31();
                *row[40] = ms_8_bits_col40;
                let split_16_low_part_size_8_output_tmp_754f3_47 = [
                    ((input_a_tag_limb_0_col12) - ((ms_8_bits_col40) * (M31_256))),
                    ms_8_bits_col40,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_48 = ((blake_g_gate_input[6].high()) >> (UInt16_8));
                let ms_8_bits_col41 = ms_8_bits_tmp_754f3_48.as_m31();
                *row[41] = ms_8_bits_col41;
                let split_16_low_part_size_8_output_tmp_754f3_49 = [
                    ((input_a_tag_limb_1_col13) - ((ms_8_bits_col41) * (M31_256))),
                    ms_8_bits_col41,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_50 =
                    ((xor_rot_32_r_16_output_tmp_754f3_21.low()) >> (UInt16_8));
                let ms_8_bits_col42 = ms_8_bits_tmp_754f3_50.as_m31();
                *row[42] = ms_8_bits_col42;
                let split_16_low_part_size_8_output_tmp_754f3_51 = [
                    ((xor_rot_16_output_tmp_754f3_20.low().as_m31())
                        - ((ms_8_bits_col42) * (M31_256))),
                    ms_8_bits_col42,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_52 =
                    ((xor_rot_32_r_16_output_tmp_754f3_21.high()) >> (UInt16_8));
                let ms_8_bits_col43 = ms_8_bits_tmp_754f3_52.as_m31();
                *row[43] = ms_8_bits_col43;
                let split_16_low_part_size_8_output_tmp_754f3_53 = [
                    ((xor_rot_16_output_tmp_754f3_20.high().as_m31())
                        - ((ms_8_bits_col43) * (M31_256))),
                    ms_8_bits_col43,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_54 = ((blake_g_gate_input[9].low()) >> (UInt16_8));
                let ms_8_bits_col44 = ms_8_bits_tmp_754f3_54.as_m31();
                *row[44] = ms_8_bits_col44;
                let split_16_low_part_size_8_output_tmp_754f3_55 = [
                    ((input_d_tag_limb_0_col18) - ((ms_8_bits_col44) * (M31_256))),
                    ms_8_bits_col44,
                ];

                // Split 16 Low Part Size 8.

                let ms_8_bits_tmp_754f3_56 = ((blake_g_gate_input[9].high()) >> (UInt16_8));
                let ms_8_bits_col45 = ms_8_bits_tmp_754f3_56.as_m31();
                *row[45] = ms_8_bits_col45;
                let split_16_low_part_size_8_output_tmp_754f3_57 = [
                    ((input_d_tag_limb_1_col19) - ((ms_8_bits_col45) * (M31_256))),
                    ms_8_bits_col45,
                ];

                *sub_component_inputs.verify_bitwise_xor_8[2] = [
                    ms_8_bits_col40,
                    ms_8_bits_col42,
                    split_16_low_part_size_8_output_tmp_754f3_55[0],
                ];
                *lookup_data.verify_bitwise_xor_8_2 = [
                    M31_112558620,
                    ms_8_bits_col40,
                    ms_8_bits_col42,
                    split_16_low_part_size_8_output_tmp_754f3_55[0],
                ];
                *sub_component_inputs.verify_bitwise_xor_8[3] = [
                    split_16_low_part_size_8_output_tmp_754f3_49[0],
                    split_16_low_part_size_8_output_tmp_754f3_53[0],
                    ms_8_bits_col44,
                ];
                *lookup_data.verify_bitwise_xor_8_3 = [
                    M31_112558620,
                    split_16_low_part_size_8_output_tmp_754f3_49[0],
                    split_16_low_part_size_8_output_tmp_754f3_53[0],
                    ms_8_bits_col44,
                ];
                *sub_component_inputs.verify_bitwise_xor_8[4] = [
                    ms_8_bits_col41,
                    ms_8_bits_col43,
                    split_16_low_part_size_8_output_tmp_754f3_57[0],
                ];
                *lookup_data.verify_bitwise_xor_8_4 = [
                    M31_112558620,
                    ms_8_bits_col41,
                    ms_8_bits_col43,
                    split_16_low_part_size_8_output_tmp_754f3_57[0],
                ];
                *sub_component_inputs.verify_bitwise_xor_8[5] = [
                    split_16_low_part_size_8_output_tmp_754f3_47[0],
                    split_16_low_part_size_8_output_tmp_754f3_51[0],
                    ms_8_bits_col45,
                ];
                *lookup_data.verify_bitwise_xor_8_5 = [
                    M31_112558620,
                    split_16_low_part_size_8_output_tmp_754f3_47[0],
                    split_16_low_part_size_8_output_tmp_754f3_51[0],
                    ms_8_bits_col45,
                ];

                // Verify Xor Rot 32 R 7.

                // Split 16 Low Part Size 7.

                let ms_9_bits_tmp_754f3_60 =
                    ((xor_rot_32_r_12_output_tmp_754f3_43.low()) >> (UInt16_7));
                let ms_9_bits_col46 = ms_9_bits_tmp_754f3_60.as_m31();
                *row[46] = ms_9_bits_col46;
                let split_16_low_part_size_7_output_tmp_754f3_61 = [
                    ((xor_rot_12_output_tmp_754f3_42.low().as_m31())
                        - ((ms_9_bits_col46) * (M31_128))),
                    ms_9_bits_col46,
                ];

                // Split 16 Low Part Size 7.

                let ms_9_bits_tmp_754f3_62 =
                    ((xor_rot_32_r_12_output_tmp_754f3_43.high()) >> (UInt16_7));
                let ms_9_bits_col47 = ms_9_bits_tmp_754f3_62.as_m31();
                *row[47] = ms_9_bits_col47;
                let split_16_low_part_size_7_output_tmp_754f3_63 = [
                    ((xor_rot_12_output_tmp_754f3_42.high().as_m31())
                        - ((ms_9_bits_col47) * (M31_128))),
                    ms_9_bits_col47,
                ];

                // Split 16 Low Part Size 7.

                let ms_9_bits_tmp_754f3_64 = ((blake_g_gate_input[8].low()) >> (UInt16_7));
                let ms_9_bits_col48 = ms_9_bits_tmp_754f3_64.as_m31();
                *row[48] = ms_9_bits_col48;
                let split_16_low_part_size_7_output_tmp_754f3_65 = [
                    ((input_c_tag_limb_0_col16) - ((ms_9_bits_col48) * (M31_128))),
                    ms_9_bits_col48,
                ];

                // Split 16 Low Part Size 7.

                let ms_9_bits_tmp_754f3_66 = ((blake_g_gate_input[8].high()) >> (UInt16_7));
                let ms_9_bits_col49 = ms_9_bits_tmp_754f3_66.as_m31();
                *row[49] = ms_9_bits_col49;
                let split_16_low_part_size_7_output_tmp_754f3_67 = [
                    ((input_c_tag_limb_1_col17) - ((ms_9_bits_col49) * (M31_128))),
                    ms_9_bits_col49,
                ];

                // Split 16 Low Part Size 9.

                let ms_7_bits_tmp_754f3_68 = ((blake_g_gate_input[7].low()) >> (UInt16_9));
                let ms_7_bits_col50 = ms_7_bits_tmp_754f3_68.as_m31();
                *row[50] = ms_7_bits_col50;
                let split_16_low_part_size_9_output_tmp_754f3_69 = [
                    ((input_b_tag_limb_0_col14) - ((ms_7_bits_col50) * (M31_512))),
                    ms_7_bits_col50,
                ];

                // Split 16 Low Part Size 9.

                let ms_7_bits_tmp_754f3_70 = ((blake_g_gate_input[7].high()) >> (UInt16_9));
                let ms_7_bits_col51 = ms_7_bits_tmp_754f3_70.as_m31();
                *row[51] = ms_7_bits_col51;
                let split_16_low_part_size_9_output_tmp_754f3_71 = [
                    ((input_b_tag_limb_1_col15) - ((ms_7_bits_col51) * (M31_512))),
                    ms_7_bits_col51,
                ];

                *sub_component_inputs.verify_bitwise_xor_9[0] = [
                    ms_9_bits_col46,
                    ms_9_bits_col48,
                    split_16_low_part_size_9_output_tmp_754f3_69[0],
                ];
                *lookup_data.verify_bitwise_xor_9_0 = [
                    M31_95781001,
                    ms_9_bits_col46,
                    ms_9_bits_col48,
                    split_16_low_part_size_9_output_tmp_754f3_69[0],
                ];
                *sub_component_inputs.verify_bitwise_xor_7[0] = [
                    split_16_low_part_size_7_output_tmp_754f3_63[0],
                    split_16_low_part_size_7_output_tmp_754f3_67[0],
                    ms_7_bits_col50,
                ];
                *lookup_data.verify_bitwise_xor_7_0 = [
                    M31_62225763,
                    split_16_low_part_size_7_output_tmp_754f3_63[0],
                    split_16_low_part_size_7_output_tmp_754f3_67[0],
                    ms_7_bits_col50,
                ];
                *sub_component_inputs.verify_bitwise_xor_9[1] = [
                    ms_9_bits_col47,
                    ms_9_bits_col49,
                    split_16_low_part_size_9_output_tmp_754f3_71[0],
                ];
                *lookup_data.verify_bitwise_xor_9_1 = [
                    M31_95781001,
                    ms_9_bits_col47,
                    ms_9_bits_col49,
                    split_16_low_part_size_9_output_tmp_754f3_71[0],
                ];
                *sub_component_inputs.verify_bitwise_xor_7[1] = [
                    split_16_low_part_size_7_output_tmp_754f3_61[0],
                    split_16_low_part_size_7_output_tmp_754f3_65[0],
                    ms_7_bits_col51,
                ];
                *lookup_data.verify_bitwise_xor_7_1 = [
                    M31_62225763,
                    split_16_low_part_size_7_output_tmp_754f3_61[0],
                    split_16_low_part_size_7_output_tmp_754f3_65[0],
                    ms_7_bits_col51,
                ];

                *lookup_data.gate_0 = [
                    M31_378353459,
                    blake_g_gate_input_addr_a,
                    input_a_limb_0_col0,
                    input_a_limb_1_col1,
                ];
                *lookup_data.gate_1 = [
                    M31_378353459,
                    blake_g_gate_input_addr_b,
                    input_b_limb_0_col2,
                    input_b_limb_1_col3,
                ];
                *lookup_data.gate_2 = [
                    M31_378353459,
                    blake_g_gate_input_addr_c,
                    input_c_limb_0_col4,
                    input_c_limb_1_col5,
                ];
                *lookup_data.gate_3 = [
                    M31_378353459,
                    blake_g_gate_input_addr_d,
                    input_d_limb_0_col6,
                    input_d_limb_1_col7,
                ];
                *lookup_data.gate_4 = [
                    M31_378353459,
                    blake_g_gate_input_addr_f0,
                    input_f0_limb_0_col8,
                    input_f0_limb_1_col9,
                ];
                *lookup_data.gate_5 = [
                    M31_378353459,
                    blake_g_gate_input_addr_f1,
                    input_f1_limb_0_col10,
                    input_f1_limb_1_col11,
                ];
                *lookup_data.gate_6 = [
                    M31_378353459,
                    blake_g_gate_output_addr_a,
                    input_a_tag_limb_0_col12,
                    input_a_tag_limb_1_col13,
                ];
                *lookup_data.gate_7 = [
                    M31_378353459,
                    blake_g_gate_output_addr_b,
                    input_b_tag_limb_0_col14,
                    input_b_tag_limb_1_col15,
                ];
                *lookup_data.gate_8 = [
                    M31_378353459,
                    blake_g_gate_output_addr_c,
                    input_c_tag_limb_0_col16,
                    input_c_tag_limb_1_col17,
                ];
                *lookup_data.gate_9 = [
                    M31_378353459,
                    blake_g_gate_output_addr_d,
                    input_d_tag_limb_0_col18,
                    input_d_tag_limb_1_col19,
                ];
                *lookup_data.mults_0 = blake_g_gate_multiplicity;
            },
        );

    (trace, lookup_data, sub_component_inputs)
}

#[derive(Uninitialized, IterMut, ParIterMut)]
struct LookupData {
    gate_0: Vec<[PackedM31; 4]>,
    gate_1: Vec<[PackedM31; 4]>,
    gate_2: Vec<[PackedM31; 4]>,
    gate_3: Vec<[PackedM31; 4]>,
    gate_4: Vec<[PackedM31; 4]>,
    gate_5: Vec<[PackedM31; 4]>,
    gate_6: Vec<[PackedM31; 4]>,
    gate_7: Vec<[PackedM31; 4]>,
    gate_8: Vec<[PackedM31; 4]>,
    gate_9: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_12_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_12_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_4_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_4_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_7_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_7_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_2: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_3: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_4: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_5: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_b_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_8_b_1: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_9_0: Vec<[PackedM31; 4]>,
    verify_bitwise_xor_9_1: Vec<[PackedM31; 4]>,
    mults_0: Vec<PackedM31>,
}

/// Defers Blake-G interaction generation until the Fiat-Shamir lookup
/// challenges exist. Only the immutable public cache handle and the current
/// witness view survive the base-commit boundary.
pub(crate) struct PersistentInteractionClaimGenerator<'a, 'cache> {
    context_values: ValuesView<'a>,
    cache: &'cache PersistentPreprocessedCircuit,
    log_size: u32,
}

#[derive(Clone, Copy)]
enum PersistentLookupColumn {
    Xor8_0_1,
    Xor8b0_1,
    Xor12_0Xor4_0,
    Xor12_1Xor4_1,
    Xor8_2_3,
    Xor8_4_5,
    Xor9_0Xor7_0,
    Xor9_1Xor7_1,
    Gate0_1,
    Gate2_3,
    Gate4_5,
    Gate6_7,
    Gate8_9,
}

const PERSISTENT_LOOKUP_COLUMNS: [PersistentLookupColumn; 13] = [
    PersistentLookupColumn::Xor8_0_1,
    PersistentLookupColumn::Xor8b0_1,
    PersistentLookupColumn::Xor12_0Xor4_0,
    PersistentLookupColumn::Xor12_1Xor4_1,
    PersistentLookupColumn::Xor8_2_3,
    PersistentLookupColumn::Xor8_4_5,
    PersistentLookupColumn::Xor9_0Xor7_0,
    PersistentLookupColumn::Xor9_1Xor7_1,
    PersistentLookupColumn::Gate0_1,
    PersistentLookupColumn::Gate2_3,
    PersistentLookupColumn::Gate4_5,
    PersistentLookupColumn::Gate6_7,
    PersistentLookupColumn::Gate8_9,
];

fn persistent_lookup_fraction(
    column: PersistentLookupColumn,
    lookup_data: &LookupData,
    row: usize,
    common_lookup_elements: &relations::CommonLookupElements,
) -> (PackedQM31, PackedQM31) {
    let pair = |values0: &[PackedM31; 4], values1: &[PackedM31; 4]| {
        let denom0: PackedQM31 = common_lookup_elements.combine(values0);
        let denom1: PackedQM31 = common_lookup_elements.combine(values1);
        (denom0 + denom1, denom0 * denom1)
    };
    match column {
        PersistentLookupColumn::Xor8_0_1 => {
            pair(&lookup_data.verify_bitwise_xor_8_0[row], &lookup_data.verify_bitwise_xor_8_1[row])
        }
        PersistentLookupColumn::Xor8b0_1 => pair(
            &lookup_data.verify_bitwise_xor_8_b_0[row],
            &lookup_data.verify_bitwise_xor_8_b_1[row],
        ),
        PersistentLookupColumn::Xor12_0Xor4_0 => pair(
            &lookup_data.verify_bitwise_xor_12_0[row],
            &lookup_data.verify_bitwise_xor_4_0[row],
        ),
        PersistentLookupColumn::Xor12_1Xor4_1 => pair(
            &lookup_data.verify_bitwise_xor_12_1[row],
            &lookup_data.verify_bitwise_xor_4_1[row],
        ),
        PersistentLookupColumn::Xor8_2_3 => {
            pair(&lookup_data.verify_bitwise_xor_8_2[row], &lookup_data.verify_bitwise_xor_8_3[row])
        }
        PersistentLookupColumn::Xor8_4_5 => {
            pair(&lookup_data.verify_bitwise_xor_8_4[row], &lookup_data.verify_bitwise_xor_8_5[row])
        }
        PersistentLookupColumn::Xor9_0Xor7_0 => {
            pair(&lookup_data.verify_bitwise_xor_9_0[row], &lookup_data.verify_bitwise_xor_7_0[row])
        }
        PersistentLookupColumn::Xor9_1Xor7_1 => {
            pair(&lookup_data.verify_bitwise_xor_9_1[row], &lookup_data.verify_bitwise_xor_7_1[row])
        }
        PersistentLookupColumn::Gate0_1 => pair(&lookup_data.gate_0[row], &lookup_data.gate_1[row]),
        PersistentLookupColumn::Gate2_3 => pair(&lookup_data.gate_2[row], &lookup_data.gate_3[row]),
        PersistentLookupColumn::Gate4_5 => pair(&lookup_data.gate_4[row], &lookup_data.gate_5[row]),
        PersistentLookupColumn::Gate6_7 => {
            let (numerator, denominator) = pair(&lookup_data.gate_6[row], &lookup_data.gate_7[row]);
            (-numerator * lookup_data.mults_0[row], denominator)
        }
        PersistentLookupColumn::Gate8_9 => {
            let (numerator, denominator) = pair(&lookup_data.gate_8[row], &lookup_data.gate_9[row]);
            (-numerator * lookup_data.mults_0[row], denominator)
        }
    }
}

fn copy_component_trace_rows(
    target: &mut ComponentTrace<N_TRACE_COLUMNS>,
    offset: usize,
    mut source: ComponentTrace<N_TRACE_COLUMNS>,
) -> Result<(), PersistentPreprocessedCacheError> {
    let source_rows = 1 << (source.log_size() - LOG_N_LANES);
    let end =
        offset.checked_add(source_rows).ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent trace row range overflows",
        ))?;
    if end > 1 << (target.log_size() - LOG_N_LANES) {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent trace row range exceeds its destination",
        ));
    }
    for (mut destination, mut source) in target.iter_mut().skip(offset).zip(source.iter_mut()) {
        for (destination, source) in destination.iter_mut().zip(source.iter_mut()) {
            **destination = **source;
        }
    }
    Ok(())
}

fn add_sub_component_inputs(
    inputs: SubComponentInputs,
    verify_bitwise_xor_8_state: &verify_bitwise_xor_8::ClaimGenerator,
    verify_bitwise_xor_12_state: &verify_bitwise_xor_12::ClaimGenerator,
    verify_bitwise_xor_4_state: &verify_bitwise_xor_4::ClaimGenerator,
    verify_bitwise_xor_9_state: &verify_bitwise_xor_9::ClaimGenerator,
    verify_bitwise_xor_7_state: &verify_bitwise_xor_7::ClaimGenerator,
) {
    for inputs in inputs.verify_bitwise_xor_8 {
        verify_bitwise_xor_8_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in inputs.verify_bitwise_xor_8_b {
        verify_bitwise_xor_8_state.add_packed_inputs(&inputs, 1);
    }
    for inputs in inputs.verify_bitwise_xor_12 {
        verify_bitwise_xor_12_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in inputs.verify_bitwise_xor_4 {
        verify_bitwise_xor_4_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in inputs.verify_bitwise_xor_9 {
        verify_bitwise_xor_9_state.add_packed_inputs(&inputs, 0);
    }
    for inputs in inputs.verify_bitwise_xor_7 {
        verify_bitwise_xor_7_state.add_packed_inputs(&inputs, 0);
    }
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
            &self.lookup_data.verify_bitwise_xor_8_b_0,
            &self.lookup_data.verify_bitwise_xor_8_b_1,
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
            &self.lookup_data.verify_bitwise_xor_12_0,
            &self.lookup_data.verify_bitwise_xor_4_0,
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
            &self.lookup_data.verify_bitwise_xor_12_1,
            &self.lookup_data.verify_bitwise_xor_4_1,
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
            &self.lookup_data.verify_bitwise_xor_9_0,
            &self.lookup_data.verify_bitwise_xor_7_0,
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
            &self.lookup_data.verify_bitwise_xor_9_1,
            &self.lookup_data.verify_bitwise_xor_7_1,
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
        (col_gen.par_iter_mut(), &self.lookup_data.gate_2, &self.lookup_data.gate_3)
            .into_par_iter()
            .for_each(|(writer, values0, values1)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(denom0 + denom1, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (col_gen.par_iter_mut(), &self.lookup_data.gate_4, &self.lookup_data.gate_5)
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
            &self.lookup_data.gate_6,
            &self.lookup_data.gate_7,
            &self.lookup_data.mults_0,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1, mults_0)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(-(denom0 + denom1) * *mults_0, denom0 * denom1);
            });
        col_gen.finalize_col();

        let mut col_gen = logup_gen.new_col();
        (
            col_gen.par_iter_mut(),
            &self.lookup_data.gate_8,
            &self.lookup_data.gate_9,
            &self.lookup_data.mults_0,
        )
            .into_par_iter()
            .for_each(|(writer, values0, values1, mults_0)| {
                let denom0: PackedQM31 = common_lookup_elements.combine(values0);
                let denom1: PackedQM31 = common_lookup_elements.combine(values1);
                writer.write_frac(-(denom0 + denom1) * *mults_0, denom0 * denom1);
            });
        col_gen.finalize_col();

        let (trace, claimed_sum) = logup_gen.finalize_last();

        (trace, InteractionClaim { claimed_sum })
    }
}

/// Replays the verified public Blake-G columns only after lookup challenges
/// are drawn. The replay reconstructs each LogUp column in bounded chunks, so
/// no witness-derived Blake lookup table survives the base commitment.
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
            "Blake G persistent interaction log size does not match base trace",
        ));
    }
    let layout = persistent_blake_g_gate_layout(lookup_generator.cache)?;
    if layout.log_size != log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "Blake G persistent interaction log size does not match cache metadata",
        ));
    }

    let packed_rows = layout.n_rows / N_LANES;
    let mut logup_gen = LogupTraceGenerator::new(log_size);
    for column in PERSISTENT_LOOKUP_COLUMNS {
        let mut col_gen = logup_gen.new_col();
        {
            let mut writers = col_gen.iter_mut();
            let mut written_rows = 0;
            visit_persistent_blake_g_lookup_chunks(
                lookup_generator.cache,
                &layout,
                &lookup_generator.context_values,
                |offset, lookup_data| {
                    if offset != written_rows {
                        return Err(PersistentPreprocessedCacheError::InvalidFormat(
                            "Blake G persistent interaction chunks are not contiguous",
                        ));
                    }
                    for row in 0..lookup_data.mults_0.len() {
                        let writer = writers.next().ok_or(
                            PersistentPreprocessedCacheError::InvalidFormat(
                                "Blake G persistent interaction has too many rows",
                            ),
                        )?;
                        let (numerator, denominator) = persistent_lookup_fraction(
                            column,
                            &lookup_data,
                            row,
                            common_lookup_elements,
                        );
                        writer.write_frac(numerator, denominator);
                    }
                    written_rows = written_rows.checked_add(lookup_data.mults_0.len()).ok_or(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "Blake G persistent interaction row count overflows",
                        ),
                    )?;
                    Ok(())
                },
            )?;
            if written_rows != packed_rows || writers.next().is_some() {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "Blake G persistent interaction did not fill the expected lookup column",
                ));
            }
        }
        col_gen.finalize_col();
    }

    let (trace, claimed_sum) = logup_gen.finalize_last();
    Ok((trace, InteractionClaim { claimed_sum }))
}
