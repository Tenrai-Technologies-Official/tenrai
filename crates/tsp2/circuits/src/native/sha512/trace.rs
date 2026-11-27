use circuit_verifier::relations::CommonLookupElements;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::{
    core::{
        fields::{
            m31::{BaseField, M31, P},
            qm31::SecureField,
        },
        poly::circle::CanonicCoset,
        utils::{bit_reverse_index, coset_index_to_circle_domain_index},
    },
    prover::{
        backend::simd::{
            SimdBackend,
            column::BaseColumn,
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
    A_CARRY_BITS, BLINDING, BLINDING_ADDRESS_BASE, CARRY_LIMBS, COL_A, COL_CA, COL_CE, COL_CW,
    COL_E, COL_W, FIRST_POST_ROW, GATE_RELATION_ID, LOGUP_BATCH, N_BASE_COLUMNS, N_SLOTS, PRE_ROWS,
    RANDOM_NUMERATOR_COLUMN, ROUNDS, ROWS_PER_CALL, Sha512CallTopology, Sha512CallValues,
    W_CARRY_BITS, big_sigma0, big_sigma1, preprocessed_column_ids, sha512_rounds, small_sigma0,
    small_sigma1,
};
use crate::native::blinding::ComponentBlinding;

const ADDRESS_COLUMN: usize = 8;
const NUMERATOR_COLUMN: usize = ADDRESS_COLUMN + N_SLOTS;
const SIGN_COLUMN: usize = 4;
use crate::hash::sha384::SHA512_ROUND_CONSTANTS;

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

const BLINDING_SEED_LABEL: &[u8] = b"TSP2/NATIVE-SHA512/BLINDING-ROWS";

/// Base columns in storage order, plus the logical-row view needed for the interaction trace.
pub(crate) struct Sha512BaseTrace {
    pub(crate) log_size: u32,
    pub(crate) columns: Vec<Vec<u32>>,
    pub(crate) outputs: Vec<[u64; 8]>,
}

impl Sha512BaseTrace {
    pub(crate) fn evaluations(&self) -> Vec<Evaluation> {
        to_evaluations(self.log_size, &self.columns)
    }
}

pub(crate) fn storage_index(row: usize, log_size: u32) -> usize {
    bit_reverse_index(coset_index_to_circle_domain_index(row, log_size), log_size)
}

pub(crate) fn to_evaluations(log_size: u32, columns: &[Vec<u32>]) -> Vec<Evaluation> {
    let domain = CanonicCoset::new(log_size).circle_domain();
    columns
        .iter()
        .map(|column| {
            let values = column.iter().map(|&value| M31::from_u32_unchecked(value));
            CircleEvaluation::new(domain, BaseColumn::from_iter(values))
        })
        .collect()
}

pub(crate) fn negate(value: u32) -> u32 {
    if value == 0 { 0 } else { P - value }
}

fn limb_part(word: u64, limb: usize) -> u64 {
    let (start, width) = CARRY_LIMBS[limb];
    (word >> start) & ((1_u64 << width) - 1)
}

fn write_word(columns: &mut [Vec<u32>], first: usize, index: usize, word: u64) {
    for bit in 0..64 {
        columns[first + bit][index] = ((word >> bit) & 1) as u32;
    }
}

fn write_carries(
    columns: &mut [Vec<u32>],
    first: usize,
    bits: usize,
    index: usize,
    carries: [u64; 3],
) {
    for (limb, carry) in carries.into_iter().enumerate() {
        assert!(carry < 1 << bits, "SHA-512 carry exceeds its bit budget");
        for bit in 0..bits {
            columns[first + bits * limb + bit][index] = ((carry >> bit) & 1) as u32;
        }
    }
}

/// Carries of `result = sum(words)` over the fixed limb split, checked exactly.
fn limb_carries(words: &[u64], result: u64) -> [u64; 3] {
    let mut carries = [0; 3];
    let mut carry_in = 0;
    for limb in 0..3 {
        let width = CARRY_LIMBS[limb].1;
        let total = words.iter().map(|&word| limb_part(word, limb)).sum::<u64>() + carry_in;
        let low = limb_part(result, limb);
        assert_eq!(
            (total - low) % (1 << width),
            0,
            "SHA-512 limb sum is not exact"
        );
        carries[limb] = (total - low) >> width;
        carry_in = carries[limb];
    }
    carries
}

/// Expands a one-time seed into uniform M31 values for the blinding rows.
pub(crate) fn blinding_values(label: &[u8], seed: &[u8; 32], count: usize) -> Vec<u32> {
    let mut xof = Shake256::default();
    xof.update(label);
    xof.update(seed);
    let mut reader = xof.finalize_xof();
    let mut values = Vec::with_capacity(count);
    let mut bytes = [0_u8; 4];
    while values.len() < count {
        reader.read(&mut bytes);
        let candidate = u32::from_le_bytes(bytes) & P;
        if candidate < P {
            values.push(candidate);
        }
    }
    values
}

pub(crate) fn sha512_base_trace(
    calls: &[Sha512CallValues],
    log_size: u32,
    blinding_seed: &[u8; 32],
) -> Sha512BaseTrace {
    sha512_base_trace_with(calls, log_size, blinding_seed, BLINDING)
}

pub(crate) fn sha512_base_trace_with(
    calls: &[Sha512CallValues],
    log_size: u32,
    blinding_seed: &[u8; 32],
    blinding: ComponentBlinding,
) -> Sha512BaseTrace {
    let rows = 1_usize << log_size;
    assert!(
        calls.len() * ROWS_PER_CALL + blinding.rows() <= rows,
        "SHA-512 trace too small"
    );
    let mut columns = vec![vec![0_u32; rows]; N_BASE_COLUMNS];
    let mut outputs = Vec::with_capacity(calls.len());
    for (call, values) in calls.iter().enumerate() {
        let base = call * ROWS_PER_CALL;
        let rounds = sha512_rounds(values);
        let input = values.state_in;
        let at = |row: usize| storage_index(base + row, log_size);
        for pre in 0..PRE_ROWS {
            write_word(&mut columns, COL_A, at(pre), input[3 - pre]);
            write_word(&mut columns, COL_E, at(pre), input[7 - pre]);
        }
        let a_at = |t: isize| {
            if t < 0 {
                input[(-1 - t) as usize]
            } else {
                rounds.a[t as usize]
            }
        };
        let e_at = |t: isize| {
            if t < 0 {
                input[(3 - t) as usize]
            } else {
                rounds.e[t as usize]
            }
        };
        for (t, round_constant) in SHA512_ROUND_CONSTANTS.iter().enumerate().take(ROUNDS) {
            let index = at(PRE_ROWS + t);
            let s = t as isize;
            let (a, b, c, d) = (a_at(s - 1), a_at(s - 2), a_at(s - 3), a_at(s - 4));
            let (e, f, g, h) = (e_at(s - 1), e_at(s - 2), e_at(s - 3), e_at(s - 4));
            let w = rounds.w[t];
            write_word(&mut columns, COL_A, index, rounds.a[t]);
            write_word(&mut columns, COL_E, index, rounds.e[t]);
            write_word(&mut columns, COL_W, index, w);
            let t1 = [h, big_sigma1(e), (e & f) ^ (!e & g), *round_constant, w];
            let t2 = [big_sigma0(a), (a & b) ^ (a & c) ^ (b & c)];
            let a_terms: Vec<u64> = t1.iter().chain(t2.iter()).copied().collect();
            let e_terms: Vec<u64> = std::iter::once(d).chain(t1.iter().copied()).collect();
            let carry_a = limb_carries(&a_terms, rounds.a[t]);
            let carry_e = limb_carries(&e_terms, rounds.e[t]);
            write_carries(&mut columns, COL_CA, A_CARRY_BITS, index, carry_a);
            write_carries(&mut columns, COL_CE, A_CARRY_BITS, index, carry_e);
            if t >= 16 {
                let schedule = [
                    small_sigma1(rounds.w[t - 2]),
                    rounds.w[t - 7],
                    small_sigma0(rounds.w[t - 15]),
                    rounds.w[t - 16],
                ];
                let carry_w = limb_carries(&schedule, w);
                write_carries(&mut columns, COL_CW, W_CARRY_BITS, index, carry_w);
            }
        }
        for post in 0..4 {
            let index = at(FIRST_POST_ROW + post);
            let (a_word, e_word) = (rounds.state_out[3 - post], rounds.state_out[7 - post]);
            write_word(&mut columns, COL_A, index, a_word);
            write_word(&mut columns, COL_E, index, e_word);
            let carry_a = limb_carries(&[rounds.a[76 + post], input[3 - post]], a_word);
            let carry_e = limb_carries(&[rounds.e[76 + post], input[7 - post]], e_word);
            write_carries(&mut columns, COL_CA, A_CARRY_BITS, index, carry_a);
            write_carries(&mut columns, COL_CE, A_CARRY_BITS, index, carry_e);
        }
        outputs.push(rounds.state_out);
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
    let cells = RANDOM_NUMERATOR_COLUMN..RANDOM_NUMERATOR_COLUMN + 4 * N_SLOTS / LOGUP_BATCH;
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
    Sha512BaseTrace {
        log_size,
        columns,
        outputs,
    }
}

/// Selectors, round constants, slot addresses and signed slot numerators.
pub(crate) fn sha512_preprocessed_columns(
    topologies: &[Sha512CallTopology],
    log_size: u32,
) -> Vec<(PreProcessedColumnId, Evaluation)> {
    sha512_preprocessed_columns_with(topologies, log_size, None, BLINDING)
}

/// With `claim_address`, the removed row of the last blinding pair looks up
/// `claim_address + batch` instead, so that the pair no longer cancels in this
/// component and its claimed sum carries the pair's randomness.
pub(crate) fn sha512_preprocessed_columns_with(
    topologies: &[Sha512CallTopology],
    log_size: u32,
    claim_address: Option<u32>,
    blinding: ComponentBlinding,
) -> Vec<(PreProcessedColumnId, Evaluation)> {
    let rows = 1_usize << log_size;
    assert!(topologies.len() * ROWS_PER_CALL + blinding.rows() <= rows);
    let ids = preprocessed_column_ids();
    let mut columns = vec![vec![0_u32; rows]; ids.len()];
    let [is_round, is_sched, is_post, is_active] = [0, 1, 2, 3];
    let k_column = 5;
    let address_column = ADDRESS_COLUMN;
    let numerator_column = NUMERATOR_COLUMN;
    for value in &mut columns[is_active] {
        *value = 1;
    }
    for (call, topology) in topologies.iter().enumerate() {
        let base = call * ROWS_PER_CALL;
        let at = |row: usize| storage_index(base + row, log_size);
        for pre in 0..PRE_ROWS {
            let index = at(pre);
            for limb in 0..4 {
                columns[address_column + limb][index] = topology.state_in[3 - pre][limb];
                columns[address_column + 4 + limb][index] = topology.state_in[7 - pre][limb];
                columns[numerator_column + limb][index] = 1;
                columns[numerator_column + 4 + limb][index] = 1;
            }
        }
        for (t, round_constant) in SHA512_ROUND_CONSTANTS.iter().enumerate().take(ROUNDS) {
            let index = at(PRE_ROWS + t);
            columns[is_round][index] = 1;
            columns[is_sched][index] = u32::from(t >= 16);
            for limb in 0..3 {
                columns[k_column + limb][index] = limb_part(*round_constant, limb) as u32;
            }
            if t < 16 {
                for limb in 0..4 {
                    columns[address_column + 8 + limb][index] = topology.block[t][limb];
                    columns[numerator_column + 8 + limb][index] = 1;
                }
            }
        }
        for post in 0..4 {
            let index = at(FIRST_POST_ROW + post);
            columns[is_post][index] = 1;
            for limb in 0..4 {
                columns[address_column + limb][index] = topology.state_out[3 - post][limb];
                columns[address_column + 4 + limb][index] = topology.state_out[7 - post][limb];
                columns[numerator_column + limb][index] = 1;
                columns[numerator_column + 4 + limb][index] = 1;
            }
        }
    }
    let (base_rows, _, _) = blinding.rows_at_end(log_size);
    for row in base_rows..rows {
        columns[is_active][storage_index(row, log_size)] = 0;
    }
    for pair in 0..blinding.pairs {
        let (add, remove) = blinding.pair_rows(log_size, pair);
        let (add, remove) = (
            storage_index(add, log_size),
            storage_index(remove, log_size),
        );
        columns[SIGN_COLUMN][add] = 1;
        columns[SIGN_COLUMN][remove] = negate(1);
        for batch in 0..N_SLOTS / LOGUP_BATCH {
            let address =
                BLINDING_ADDRESS_BASE + (blinding.pair_address(pair) * N_SLOTS + batch) as u32;
            let removed_address = match claim_address {
                Some(claim) if pair == blinding.pairs - 1 => claim + batch as u32,
                _ => address,
            };
            columns[address_column + batch * LOGUP_BATCH][add] = address;
            columns[address_column + batch * LOGUP_BATCH][remove] = removed_address;
        }
    }
    ids.into_iter()
        .zip(to_evaluations(log_size, &columns))
        .collect()
}

/// LogUp columns for the 12 Gate slots in batches of three, and the component's claimed sum.
pub(crate) fn sha512_interaction_trace(
    base: &Sha512BaseTrace,
    preprocessed: &[(PreProcessedColumnId, Evaluation)],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    let log_size = base.log_size;
    let address_column = ADDRESS_COLUMN;
    let numerator_column = NUMERATOR_COLUMN;
    let gate = PackedM31::broadcast(M31::from(GATE_RELATION_ID));
    let zero = PackedM31::broadcast(M31::from(0_u32));
    let packed = |column: &[u32], vec_row: usize| -> PackedM31 {
        let start = vec_row * N_LANES;
        PackedM31::from_array(std::array::from_fn(|lane| {
            M31::from_u32_unchecked(column[start + lane])
        }))
    };
    let preprocessed_packed = |column: usize, vec_row: usize| -> PackedM31 {
        preprocessed[column].1.values.data[vec_row]
    };
    let mut generator = LogupTraceGenerator::new(log_size);
    let words = [COL_A, COL_E, COL_W];
    for batch in 0..N_SLOTS / LOGUP_BATCH {
        let mut column = generator.new_col();
        for vec_row in 0..1 << (log_size - LOG_N_LANES) {
            let sign = preprocessed_packed(SIGN_COLUMN, vec_row);
            let mut numerator = PackedSecureField::broadcast(SecureField::from(M31::from(0_u32)));
            let mut denominator = PackedSecureField::broadcast(SecureField::from(M31::from(1)));
            for slot in batch * LOGUP_BATCH..(batch + 1) * LOGUP_BATCH {
                let first = words[slot / 4] + 16 * (3 - slot % 4);
                let limb = (0..16).fold(PackedM31::broadcast(M31::from(0_u32)), |acc, bit| {
                    acc + packed(&base.columns[first + bit], vec_row)
                        * PackedM31::broadcast(M31::from(1_u32 << bit))
                });
                let entry = [
                    gate,
                    preprocessed_packed(address_column + slot, vec_row),
                    limb,
                    zero,
                    zero,
                    zero,
                ];
                let denom: PackedSecureField =
                    Relation::<PackedM31, PackedSecureField>::combine(lookup_elements, &entry);
                let mut slot_numerator: PackedSecureField =
                    preprocessed_packed(numerator_column + slot, vec_row).into();
                if slot % LOGUP_BATCH == 0 {
                    let first = RANDOM_NUMERATOR_COLUMN + 4 * (slot / LOGUP_BATCH);
                    let random = PackedSecureField::from_packed_m31s(std::array::from_fn(|i| {
                        packed(&base.columns[first + i], vec_row)
                    }));
                    slot_numerator += random * sign;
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
