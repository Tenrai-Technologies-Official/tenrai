use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::fields::{
        m31::{BaseField, M31},
        qm31::SecureField,
    },
    prover::{
        backend::simd::{
            SimdBackend,
            m31::{LOG_N_LANES, N_LANES, PackedM31},
            qm31::PackedSecureField,
        },
        poly::{BitReversedOrder, circle::CircleEvaluation},
    },
};
use stwo_constraint_framework::{
    LogupTraceGenerator, Relation, preprocessed_columns::PreProcessedColumnId,
};

use super::{
    BLINDING, BLINDING_ADDRESS_BASE, BLOCKS, COL_A, COL_ACC, COL_B, COL_C, COL_CHI, COL_D, COL_K,
    KeccakCallTopology, LANES, LOGUP_BATCH, N_BASE_COLUMNS, N_BATCHES, N_SLOTS,
    RANDOM_NUMERATOR_COLUMN, RHO, ROUNDS, ROWS_PER_CALL, SLICES, keccak_rounds,
    preprocessed_column_ids, rotated_lanes,
};
use crate::hash::keccak_constants::KECCAK_ROUND_CONSTANTS;
use crate::native::blinding::ComponentBlinding;
use crate::native::sha512::{
    GATE_RELATION_ID, blinding_values, negate, to_evaluations, trace_storage_index as storage_index,
};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

const BLINDING_SEED_LABEL: &[u8] = b"TSP2/NATIVE-KECCAK-F1600/BLINDING-ROWS";
const IS_ROUND: usize = 0;
const IS_NEXT: usize = 1;
const IS_ACTIVE: usize = 2;
const FIRST_SLICE: usize = 3;
const ROUND_CONSTANT: usize = 4;
const POWER: usize = 5;
const KEEP: usize = 6;
const IO: usize = 7;
const LIMB_SLOT: usize = 8;
const BASE_ADDRESS: usize = 9;
const BLIND_SIGN: usize = 10;
const FIRST_WRAP: usize = 11;

#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct KeccakBaseTrace {
    pub(crate) log_size: u32,
    pub(crate) columns: Vec<Vec<u32>>,
    pub(crate) outputs: Vec<[u64; LANES]>,
}

impl KeccakBaseTrace {
    pub(crate) fn evaluations(&self) -> Vec<Evaluation> {
        to_evaluations(self.log_size, &self.columns)
    }
}

fn bit(word: u64, z: usize) -> u32 {
    ((word >> z) & 1) as u32
}

pub(crate) fn keccak_base_trace(
    inputs: &[[u64; LANES]],
    log_size: u32,
    blinding_seed: &[u8; 32],
) -> KeccakBaseTrace {
    keccak_base_trace_with(inputs, log_size, blinding_seed, BLINDING)
}

pub(crate) fn keccak_base_trace_with(
    inputs: &[[u64; LANES]],
    log_size: u32,
    blinding_seed: &[u8; 32],
    blinding: ComponentBlinding,
) -> KeccakBaseTrace {
    let rows = 1_usize << log_size;
    assert!(
        inputs.len() * ROWS_PER_CALL + blinding.rows() <= rows,
        "Keccak trace too small"
    );
    let mut columns = vec![vec![0_u32; rows]; N_BASE_COLUMNS];
    let mut outputs = Vec::with_capacity(inputs.len());
    for (call, input) in inputs.iter().enumerate() {
        let rounds = keccak_rounds(*input);
        for t in 0..BLOCKS {
            for z in 0..SLICES {
                let index = storage_index(call * ROWS_PER_CALL + t * SLICES + z, log_size);
                let a = rounds.a[t];
                for lane in 0..LANES {
                    columns[COL_A + lane][index] = bit(a[lane], z);
                    let chunk = z - z % 16;
                    let acc = (chunk..=z).fold(0, |acc, i| acc + (bit(a[lane], i) << (i % 16)));
                    columns[COL_ACC + lane][index] = acc;
                }
                if t == ROUNDS {
                    continue;
                }
                for x in 0..5 {
                    let parity = bit(rounds.c[t][x], z);
                    let sum: u32 = (0..5).map(|y| bit(a[x + 5 * y], z)).sum();
                    let carry = (sum - parity) / 2;
                    columns[COL_C + x][index] = parity;
                    columns[COL_K + 2 * x][index] = carry & 1;
                    columns[COL_K + 2 * x + 1][index] = carry >> 1;
                    columns[COL_D + x][index] = bit(rounds.d[t][x], z);
                }
                for lane in 0..LANES {
                    columns[COL_B + lane][index] = bit(rounds.b[t][lane], z);
                }
                columns[COL_CHI][index] = bit(rounds.chi00[t], z);
            }
        }
        outputs.push(rounds.a[ROUNDS]);
    }
    let count = (blinding.base_rows + blinding.pairs) * N_BASE_COLUMNS;
    let random = blinding_values(BLINDING_SEED_LABEL, blinding_seed, count);
    let (base_rows, _, _) = blinding.rows_at_end(log_size);
    for row in 0..blinding.base_rows {
        let index = storage_index(base_rows + row, log_size);
        for (column, values) in columns.iter_mut().enumerate() {
            values[index] = random[row * N_BASE_COLUMNS + column];
        }
    }
    // Grouped pairs look up a public value, so that their denominators are public as well.
    let cells = RANDOM_NUMERATOR_COLUMN..RANDOM_NUMERATOR_COLUMN + 4 * N_BATCHES;
    for pair in 0..blinding.pairs {
        let (added, removed) = blinding.pair_rows(log_size, pair);
        let (added, removed) = (
            storage_index(added, log_size),
            storage_index(removed, log_size),
        );
        for (column, values) in columns.iter_mut().enumerate() {
            if blinding.address_groups == 0 || cells.contains(&column) {
                let value = random[(blinding.base_rows + pair) * N_BASE_COLUMNS + column];
                values[added] = value;
                values[removed] = value;
            }
        }
    }
    KeccakBaseTrace {
        log_size,
        columns,
        outputs,
    }
}

pub(crate) fn keccak_preprocessed_columns(
    topologies: &[KeccakCallTopology],
    log_size: u32,
) -> Vec<(PreProcessedColumnId, Evaluation)> {
    keccak_preprocessed_columns_with(topologies, log_size, None, BLINDING)
}

/// With `claim_address`, the removed row of the last blinding pair has that base
/// address, so that the pair no longer cancels in this component.
pub(crate) fn keccak_preprocessed_columns_with(
    topologies: &[KeccakCallTopology],
    log_size: u32,
    claim_address: Option<u32>,
    blinding: ComponentBlinding,
) -> Vec<(PreProcessedColumnId, Evaluation)> {
    let rows = 1_usize << log_size;
    assert!(topologies.len() * ROWS_PER_CALL + blinding.rows() <= rows);
    let ids = preprocessed_column_ids();
    let mut columns = vec![vec![0_u32; rows]; ids.len()];
    let wraps: Vec<usize> = rotated_lanes().collect();
    let (base_rows, _, _) = blinding.rows_at_end(log_size);
    for row in 0..base_rows {
        let index = storage_index(row, log_size);
        let z = row % SLICES;
        columns[IS_ACTIVE][index] = 1;
        columns[FIRST_SLICE][index] = u32::from(z == 0);
        columns[POWER][index] = 1 << (z % 16);
        columns[KEEP][index] = u32::from(!z.is_multiple_of(16));
        for (offset, &lane) in wraps.iter().enumerate() {
            columns[FIRST_WRAP + offset][index] = u32::from(z < RHO[lane % 5][lane / 5]);
        }
        let call = row / ROWS_PER_CALL;
        let Some(topology) = topologies.get(call) else {
            continue;
        };
        let t = row % ROWS_PER_CALL / SLICES;
        columns[IS_ROUND][index] = u32::from(t < ROUNDS);
        columns[IS_NEXT][index] = u32::from(t >= 1);
        if t >= 1 {
            columns[ROUND_CONSTANT][index] = bit(KECCAK_ROUND_CONSTANTS[t - 1], z);
        }
        if (t == 0 || t == ROUNDS) && z % 16 == 15 {
            columns[IO][index] = 1;
            columns[LIMB_SLOT][index] = (3 - z / 16) as u32;
            columns[BASE_ADDRESS][index] = if t == 0 {
                topology.input_base
            } else {
                topology.output_base
            };
        }
    }
    for pair in 0..blinding.pairs {
        let address = BLINDING_ADDRESS_BASE + (blinding.pair_address(pair) * 4 * N_SLOTS) as u32;
        let removed_address = match claim_address {
            Some(claim) if pair == blinding.pairs - 1 => claim,
            _ => address,
        };
        let (added, removed) = blinding.pair_rows(log_size, pair);
        for (row, sign, address) in [(added, 1, address), (removed, negate(1), removed_address)] {
            let index = storage_index(row, log_size);
            columns[BLIND_SIGN][index] = sign;
            columns[BASE_ADDRESS][index] = address;
        }
    }
    ids.into_iter()
        .zip(to_evaluations(log_size, &columns))
        .collect()
}

/// LogUp columns for the 25 lane slots in batches of three, and the claimed sum.
pub(crate) fn keccak_interaction_trace(
    base: &KeccakBaseTrace,
    preprocessed: &[(PreProcessedColumnId, Evaluation)],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    let log_size = base.log_size;
    let gate = PackedM31::broadcast(M31::from(GATE_RELATION_ID));
    let zero = PackedM31::broadcast(M31::from(0_u32));
    let packed = |column: &[u32], vec_row: usize| -> PackedM31 {
        let start = vec_row * N_LANES;
        PackedM31::from_array(std::array::from_fn(|lane| {
            M31::from_u32_unchecked(column[start + lane])
        }))
    };
    let fixed = |column: usize, vec_row: usize| preprocessed[column].1.values.data[vec_row];
    let mut generator = LogupTraceGenerator::new(log_size);
    for batch in 0..N_SLOTS.div_ceil(LOGUP_BATCH) {
        let mut column = generator.new_col();
        for vec_row in 0..1 << (log_size - LOG_N_LANES) {
            let address = fixed(BASE_ADDRESS, vec_row) + fixed(LIMB_SLOT, vec_row);
            let mut numerator = PackedSecureField::broadcast(SecureField::from(M31::from(0_u32)));
            let mut denominator = PackedSecureField::broadcast(SecureField::from(M31::from(1_u32)));
            for slot in batch * LOGUP_BATCH..((batch + 1) * LOGUP_BATCH).min(N_SLOTS) {
                let slot_address = address + PackedM31::broadcast(M31::from(4 * slot as u32));
                let limb = packed(&base.columns[COL_ACC + slot], vec_row);
                let entry = [gate, slot_address, limb, zero, zero, zero];
                let denom: PackedSecureField =
                    Relation::<PackedM31, PackedSecureField>::combine(lookup_elements, &entry);
                let mut slot_numerator: PackedSecureField = fixed(IO, vec_row).into();
                if slot % LOGUP_BATCH == 0 {
                    let first = RANDOM_NUMERATOR_COLUMN + 4 * (slot / LOGUP_BATCH);
                    let random = PackedSecureField::from_packed_m31s(std::array::from_fn(|i| {
                        packed(&base.columns[first + i], vec_row)
                    }));
                    slot_numerator += random * fixed(BLIND_SIGN, vec_row);
                }
                numerator = numerator * denom + slot_numerator * denominator;
                denominator *= denom;
            }
            column.write_frac(vec_row, numerator, denominator);
        }
        column.finalize_col();
    }
    generator.finalize_last()
}
