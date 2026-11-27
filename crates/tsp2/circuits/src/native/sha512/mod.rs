mod air;
mod gadget;
pub(crate) mod provider;
pub(crate) mod proving;
mod trace;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_proof;
#[cfg(test)]
pub(crate) mod tests_zk;

use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::native::blinding::ComponentBlinding;

pub(crate) use air::Sha512CompressEval;
pub(crate) use gadget::{NATIVE_SHA512_KIND, native_compress};
pub(crate) use trace::{
    Sha512BaseTrace, sha512_base_trace, sha512_base_trace_with, sha512_interaction_trace,
    sha512_preprocessed_columns, sha512_preprocessed_columns_with,
};
pub(crate) use trace::{
    blinding_values, negate, storage_index as trace_storage_index, to_evaluations,
};

use crate::hash::sha384::SHA512_ROUND_CONSTANTS;

pub(crate) const ROUNDS: usize = 80;
pub(crate) const PRE_ROWS: usize = 4;
pub(crate) const POST_ROWS: usize = 4;
pub(crate) const ROWS_PER_CALL: usize = PRE_ROWS + ROUNDS + POST_ROWS;
pub(crate) const FIRST_POST_ROW: usize = PRE_ROWS + ROUNDS;
pub(crate) const FEED_FORWARD_OFFSET: isize = -((PRE_ROWS + ROUNDS) as isize);

pub(crate) const COL_A: usize = 0;
pub(crate) const COL_E: usize = 64;
pub(crate) const COL_W: usize = 128;
pub(crate) const COL_CA: usize = 192;
pub(crate) const COL_CE: usize = 201;
pub(crate) const COL_CW: usize = 210;
pub(crate) const N_BASE_COLUMNS: usize = 216;
/// On interaction-blinding rows these 16 carry cells hold the four random LogUp numerators.
pub(crate) const RANDOM_NUMERATOR_COLUMN: usize = COL_CA;

/// Limb split for the carry equations; every limb sum stays below 2^29 < P.
pub(crate) const CARRY_LIMBS: [(usize, usize); 3] = [(0, 26), (26, 26), (52, 12)];
pub(crate) const A_CARRY_BITS: usize = 3;
pub(crate) const W_CARRY_BITS: usize = 2;

pub(crate) const GATE_RELATION_ID: u32 = 378_353_459;
pub(crate) const N_SLOTS: usize = 12;
pub(crate) const LOGUP_BATCH: usize = 3;
pub(crate) const N_INTERACTION_COLUMNS: usize = 4 * N_SLOTS / LOGUP_BATCH;

pub(crate) const BLINDING: ComponentBlinding = crate::native::blinding::Blinding::PRODUCTION.sha;
/// Gate addresses at or above this bound never belong to a circuit variable.
pub(crate) const BLINDING_ADDRESS_BASE: u32 = 1 << 30;

pub(crate) const PREPROCESSED_SELECTORS: [&str; 5] = [
    "native_sha512_is_round",
    "native_sha512_is_sched",
    "native_sha512_is_post",
    "native_sha512_is_active",
    "native_sha512_blind_sign",
];
pub(crate) const PREPROCESSED_K: [&str; 3] =
    ["native_sha512_k0", "native_sha512_k1", "native_sha512_k2"];

/// Variable addresses of one compression's Gate inputs and outputs, all read once.
/// Words are a..h then W0..W15; limb 0 is the most significant u16, as in `Word64`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sha512CallTopology {
    pub(crate) state_in: [[u32; 4]; 8],
    pub(crate) block: [[u32; 4]; 16],
    pub(crate) state_out: [[u32; 4]; 8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sha512CallValues {
    pub(crate) state_in: [u64; 8],
    pub(crate) block: [u64; 16],
}

/// Every intermediate value of one compression, in the order the trace stores it.
pub(crate) struct Sha512Rounds {
    pub(crate) a: [u64; ROUNDS],
    pub(crate) e: [u64; ROUNDS],
    pub(crate) w: [u64; ROUNDS],
    pub(crate) state_out: [u64; 8],
}

pub(crate) fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

pub(crate) fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

pub(crate) fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

pub(crate) fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

pub(crate) fn sha512_rounds(values: &Sha512CallValues) -> Sha512Rounds {
    let mut w = [0_u64; ROUNDS];
    w[..16].copy_from_slice(&values.block);
    for t in 16..ROUNDS {
        w[t] = small_sigma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(small_sigma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = values.state_in;
    let mut a_rounds = [0_u64; ROUNDS];
    let mut e_rounds = [0_u64; ROUNDS];
    for t in 0..ROUNDS {
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(SHA512_ROUND_CONSTANTS[t])
            .wrapping_add(w[t]);
        let t2 = big_sigma0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        a_rounds[t] = a;
        e_rounds[t] = e;
    }
    let finals = [a, b, c, d, e, f, g, h];
    let state_out = std::array::from_fn(|i| values.state_in[i].wrapping_add(finals[i]));
    Sha512Rounds {
        a: a_rounds,
        e: e_rounds,
        w,
        state_out,
    }
}

pub(crate) fn limb_u16(word: u64, limb: usize) -> u32 {
    ((word >> (16 * (3 - limb))) & 0xffff) as u32
}

pub(crate) fn column_id(name: &str) -> PreProcessedColumnId {
    PreProcessedColumnId {
        id: name.to_owned(),
    }
}

pub(crate) fn slot_address_id(slot: usize) -> String {
    format!("native_sha512_addr_{slot}")
}

pub(crate) fn slot_numerator_id(slot: usize) -> String {
    format!("native_sha512_num_{slot}")
}

/// All preprocessed columns of the component, in the order the AIR reads them.
pub(crate) fn preprocessed_column_ids() -> Vec<PreProcessedColumnId> {
    PREPROCESSED_SELECTORS
        .iter()
        .chain(PREPROCESSED_K.iter())
        .map(|name| column_id(name))
        .chain((0..N_SLOTS).map(|slot| column_id(&slot_address_id(slot))))
        .chain((0..N_SLOTS).map(|slot| column_id(&slot_numerator_id(slot))))
        .collect()
}

pub(crate) fn trace_log_size(calls: usize) -> u32 {
    trace_log_size_with(calls, BLINDING)
}

pub(crate) fn trace_log_size_with(calls: usize, blinding: ComponentBlinding) -> u32 {
    let rows = calls * ROWS_PER_CALL + blinding.rows();
    rows.next_power_of_two().ilog2().max(4)
}
