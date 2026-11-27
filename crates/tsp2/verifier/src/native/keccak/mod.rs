mod air;

use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

pub(crate) use air::KeccakEval;

pub(crate) const LANES: usize = 25;
pub(crate) const RHO: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];
pub(crate) const N_BASE_COLUMNS: usize = 96;
pub(crate) const N_SLOTS: usize = LANES;
pub(crate) const LOGUP_BATCH: usize = 3;
pub(crate) const N_BATCHES: usize = N_SLOTS.div_ceil(LOGUP_BATCH);
pub(crate) const N_INTERACTION_COLUMNS: usize = 4 * N_BATCHES;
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

pub(crate) fn destination(x: usize, y: usize) -> usize {
    y + 5 * ((2 * x + 3 * y) % 5)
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
