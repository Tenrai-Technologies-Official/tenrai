mod air;
mod gadget;
#[cfg(test)]
mod proving;
mod trace;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_proof;
#[cfg(test)]
mod tests_zk;

use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::native::blinding::ComponentBlinding;

pub(crate) use air::KeccakEval;
pub(crate) use gadget::{NATIVE_KECCAK_KIND, native_keccak_f1600};
pub(crate) use trace::{
    KeccakBaseTrace, keccak_base_trace_with, keccak_interaction_trace,
    keccak_preprocessed_columns_with,
};
#[cfg(test)]
pub(crate) use trace::{keccak_base_trace, keccak_preprocessed_columns};

use crate::hash::keccak_constants::KECCAK_ROUND_CONSTANTS;

pub(crate) const LANES: usize = 25;
pub(crate) const SLICES: usize = 64;
pub(crate) const ROUNDS: usize = 24;
/// Rounds 0..23 plus one block that holds the output state.
pub(crate) const BLOCKS: usize = ROUNDS + 1;
pub(crate) const ROWS_PER_CALL: usize = BLOCKS * SLICES;

pub(crate) const RHO: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

pub(crate) const COL_A: usize = 0;
pub(crate) const COL_C: usize = 25;
pub(crate) const COL_K: usize = 30;
pub(crate) const COL_D: usize = 40;
pub(crate) const COL_B: usize = 45;
pub(crate) const COL_CHI: usize = 70;
pub(crate) const COL_ACC: usize = 71;
pub(crate) const N_BASE_COLUMNS: usize = 96;
/// On interaction-blinding rows these cells hold the random LogUp numerators.
pub(crate) const RANDOM_NUMERATOR_COLUMN: usize = 0;

pub(crate) const N_SLOTS: usize = LANES;
pub(crate) const LOGUP_BATCH: usize = 3;
pub(crate) const N_BATCHES: usize = N_SLOTS.div_ceil(LOGUP_BATCH);
pub(crate) const N_INTERACTION_COLUMNS: usize = 4 * N_BATCHES;
pub(crate) const VARS_PER_CALL: usize = 2 * 4 * LANES;

pub(crate) const BLINDING: ComponentBlinding = crate::native::blinding::Blinding::PRODUCTION.keccak;
pub(crate) const BLINDING_ADDRESS_BASE: u32 = (1 << 30) + (1 << 26);

pub(crate) const PREPROCESSED_FIXED: [&str; 11] = [
    "native_keccak_is_round",
    "native_keccak_is_next",
    "native_keccak_is_active",
    "native_keccak_first_slice",
    "native_keccak_round_constant",
    "native_keccak_power",
    "native_keccak_keep",
    "native_keccak_io",
    "native_keccak_limb_slot",
    "native_keccak_base_address",
    "native_keccak_blind_sign",
];

/// Input and output limb addresses of one permutation; each block is consecutive,
/// lane `x + 5y`, limb 0 most significant, as in `Word64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeccakCallTopology {
    pub(crate) input_base: u32,
    pub(crate) output_base: u32,
}

/// Every value of one permutation that the trace stores.
pub(crate) struct KeccakRounds {
    pub(crate) a: [[u64; LANES]; BLOCKS],
    pub(crate) c: [[u64; 5]; ROUNDS],
    pub(crate) d: [[u64; 5]; ROUNDS],
    pub(crate) b: [[u64; LANES]; ROUNDS],
    pub(crate) chi00: [u64; ROUNDS],
}

pub(crate) fn destination(x: usize, y: usize) -> usize {
    y + 5 * ((2 * x + 3 * y) % 5)
}

pub(crate) fn chi(a: u64, b: u64, c: u64) -> u64 {
    a ^ (!b & c)
}

pub(crate) fn keccak_rounds(input: [u64; LANES]) -> KeccakRounds {
    let mut rounds = KeccakRounds {
        a: [[0; LANES]; BLOCKS],
        c: [[0; 5]; ROUNDS],
        d: [[0; 5]; ROUNDS],
        b: [[0; LANES]; ROUNDS],
        chi00: [0; ROUNDS],
    };
    rounds.a[0] = input;
    for (t, round_constant) in KECCAK_ROUND_CONSTANTS.iter().enumerate().take(ROUNDS) {
        let a = rounds.a[t];
        let c: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |acc, y| acc ^ a[x + 5 * y]));
        let d: [u64; 5] = std::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
        let mut b = [0_u64; LANES];
        for y in 0..5 {
            for x in 0..5 {
                b[destination(x, y)] = (a[x + 5 * y] ^ d[x]).rotate_left(RHO[x][y] as u32);
            }
        }
        let mut next = [0_u64; LANES];
        for y in 0..5 {
            for x in 0..5 {
                next[x + 5 * y] = chi(b[x + 5 * y], b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]);
            }
        }
        rounds.chi00[t] = next[0];
        next[0] ^= round_constant;
        rounds.c[t] = c;
        rounds.d[t] = d;
        rounds.b[t] = b;
        rounds.a[t + 1] = next;
    }
    rounds
}

pub(crate) fn column_id(name: &str) -> PreProcessedColumnId {
    PreProcessedColumnId {
        id: name.to_owned(),
    }
}

pub(crate) fn wrap_id(lane: usize) -> String {
    format!("native_keccak_wrap_{lane}")
}

/// Lanes whose rotation is nonzero, in lane order; each has a wrap selector.
pub(crate) fn rotated_lanes() -> impl Iterator<Item = usize> {
    (0..LANES).filter(|&lane| RHO[lane % 5][lane / 5] != 0)
}

pub(crate) fn preprocessed_column_ids() -> Vec<PreProcessedColumnId> {
    PREPROCESSED_FIXED
        .iter()
        .map(|name| column_id(name))
        .chain(rotated_lanes().map(|lane| column_id(&wrap_id(lane))))
        .collect()
}

pub(crate) fn trace_log_size(calls: usize) -> u32 {
    trace_log_size_with(calls, BLINDING)
}

pub(crate) fn trace_log_size_with(calls: usize, blinding: ComponentBlinding) -> u32 {
    let rows = calls * ROWS_PER_CALL + blinding.rows();
    rows.next_power_of_two().ilog2().max(4)
}
