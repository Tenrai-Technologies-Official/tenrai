mod air;

use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

pub(crate) use air::Sha512CompressEval;

pub(crate) const ROUNDS: usize = 80;
pub(crate) const PRE_ROWS: usize = 4;
pub(crate) const FEED_FORWARD_OFFSET: isize = -((PRE_ROWS + ROUNDS) as isize);
pub(crate) const N_BASE_COLUMNS: usize = 216;
/// Limb split for the carry equations; every limb sum stays below 2^29 < P.
pub(crate) const CARRY_LIMBS: [(usize, usize); 3] = [(0, 26), (26, 26), (52, 12)];
pub(crate) const A_CARRY_BITS: usize = 3;
pub(crate) const W_CARRY_BITS: usize = 2;
pub(crate) const GATE_RELATION_ID: u32 = 378_353_459;
pub(crate) const N_SLOTS: usize = 12;
pub(crate) const LOGUP_BATCH: usize = 3;
pub(crate) const N_INTERACTION_COLUMNS: usize = 4 * N_SLOTS / LOGUP_BATCH;
pub(crate) const PREPROCESSED_SELECTORS: [&str; 5] = [
    "native_sha512_is_round",
    "native_sha512_is_sched",
    "native_sha512_is_post",
    "native_sha512_is_active",
    "native_sha512_blind_sign",
];
pub(crate) const PREPROCESSED_K: [&str; 3] =
    ["native_sha512_k0", "native_sha512_k1", "native_sha512_k2"];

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
