use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::fields::{
        m31::{BaseField, M31},
        qm31::{QM31, SecureField},
    },
    prover::{
        backend::simd::{SimdBackend, m31::PackedM31, qm31::PackedSecureField},
        poly::{BitReversedOrder, circle::CircleEvaluation},
    },
};
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use super::{
    layout::{
        GATE_BLINDING_ADDRESS, RANGE_BLINDING_ADDRESS, TABLE_BLINDING_RELATION_ID, TABLE_ENTRIES,
        TABLE_RESERVED_ENTRY, XOR_BLINDING_ADDRESS,
    },
    trace::logup,
};
use crate::{
    native::blinding::{Blinding, ComponentBlinding},
    native::keccak,
    native::lookups::{Lookups, add_fractions},
    native::sha512::{
        self, GATE_RELATION_ID, blinding_values, column_id, negate,
        trace_storage_index as storage_index,
    },
};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;
type Columns = Vec<Vec<u32>>;

const CLAIM_ADDRESS: u32 = (1 << 30) + (5 << 26);
pub(crate) const SINK_PAIR_ADDRESS: u32 = (1 << 30) + (6 << 26);
pub(crate) const GATE_CLAIM_ADDRESS: u32 = CLAIM_ADDRESS;
pub(crate) const RANGE_CLAIM_ADDRESS: u32 = CLAIM_ADDRESS + 8;
pub(crate) const XOR_CLAIM_ADDRESS: u32 = CLAIM_ADDRESS + 16;
pub(crate) const SHA_CLAIM_ADDRESS: u32 = CLAIM_ADDRESS + 24;
pub(crate) const KECCAK_CLAIM_ADDRESS: u32 = CLAIM_ADDRESS + 32;
pub(crate) const TABLE_CLAIM_ENTRY: u32 = TABLE_RESERVED_ENTRY + (1 << 20);

pub(crate) const SINK_PREPROCESSED: [&str; 3] = [
    "native_sink_relation",
    "native_sink_addr",
    "native_sink_sign",
];
pub(crate) const SINK_BASE_COLUMNS: usize = 5;
pub(crate) const SINK_INTERACTION_COLUMNS: usize = 4;

/// The removed row of each of the last `converted` pairs looks up a claim
/// address instead, so that its pair no longer cancels inside the component.
pub(crate) fn removed_address(
    address: u32,
    pair: usize,
    sizes: ComponentBlinding,
    claim: u32,
) -> u32 {
    if pair + sizes.claims >= sizes.pairs {
        claim + sizes.claim_offset(sizes.pairs - 1 - pair) as u32
    } else {
        address
    }
}

/// A converted pair: `+numerator` at `added` and `-numerator` at `removed`, both
/// with `value`. The sink holds the opposite fractions, so the total still cancels
/// while every component's claimed sum carries fresh randomness.
#[derive(Clone, Copy, Debug)]
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ClaimFraction {
    pub(crate) relation: u32,
    pub(crate) added: u32,
    pub(crate) removed: u32,
    pub(crate) value: M31,
    pub(crate) numerator: QM31,
}

/// The public part of every converted pair, in sink order.
pub(crate) fn claim_entries(blinding: &Blinding) -> Vec<(u32, u32, u32)> {
    let mut entries = Vec::new();
    let scalar = |relation, address: u32, sizes: ComponentBlinding, claim: u32| {
        (0..sizes.claims).map(move |j| {
            let added = address + sizes.pair_address(sizes.pairs - 1 - j) as u32;
            (relation, added, claim + sizes.claim_offset(j) as u32)
        })
    };
    entries.extend(scalar(
        GATE_RELATION_ID,
        GATE_BLINDING_ADDRESS,
        blinding.gate,
        GATE_CLAIM_ADDRESS,
    ));
    entries.extend(scalar(
        GATE_RELATION_ID,
        RANGE_BLINDING_ADDRESS,
        blinding.range,
        RANGE_CLAIM_ADDRESS,
    ));
    entries.extend(scalar(
        GATE_RELATION_ID,
        XOR_BLINDING_ADDRESS,
        blinding.xor,
        XOR_CLAIM_ADDRESS,
    ));
    entries.extend(scalar(
        TABLE_BLINDING_RELATION_ID,
        TABLE_RESERVED_ENTRY,
        blinding.table,
        TABLE_CLAIM_ENTRY,
    ));
    let sha_pair = (blinding.sha.pairs - 1) * sha512::N_SLOTS;
    for batch in 0..sha512::N_SLOTS / sha512::LOGUP_BATCH {
        let added = sha512::BLINDING_ADDRESS_BASE + (sha_pair + batch) as u32;
        entries.push((GATE_RELATION_ID, added, SHA_CLAIM_ADDRESS + batch as u32));
    }
    let keccak_pair = (blinding.keccak.pairs - 1) * 4 * keccak::N_SLOTS;
    for batch in 0..keccak::N_BATCHES {
        let slot = (4 * batch * keccak::LOGUP_BATCH) as u32;
        let added = keccak::BLINDING_ADDRESS_BASE + keccak_pair as u32 + slot;
        entries.push((GATE_RELATION_ID, added, KECCAK_CLAIM_ADDRESS + slot));
    }
    entries
}

fn cell(columns: &[Vec<u32>], column: usize, index: usize) -> M31 {
    M31::from_u32_unchecked(columns[column][index])
}

fn qm31(cells: [M31; 4]) -> QM31 {
    QM31::from_m31_array(cells)
}

/// The base columns of all components, in the order of [`claim_entries`].
pub(crate) struct ClaimSources<'a> {
    pub(crate) gate: (&'a [Vec<u32>], u32),
    pub(crate) range: (&'a [Vec<u32>], u32),
    pub(crate) xor: (&'a [Vec<u32>], u32),
    pub(crate) table: (&'a [Vec<u32>], u32),
    pub(crate) sha: (&'a [Vec<u32>], u32),
    pub(crate) keccak: (&'a [Vec<u32>], u32),
}

/// The private part of every converted pair, read from the added rows.
pub(crate) fn claim_fractions(
    sources: &ClaimSources<'_>,
    blinding: &Blinding,
) -> Vec<ClaimFraction> {
    let zero = M31::from(0_u32);
    let mut values: Vec<(M31, QM31)> = Vec::new();
    // The `j`-th converted pair, counted from the last pair.
    let converted = |log_size: u32, sizes: ComponentBlinding, j: usize| {
        storage_index(sizes.pair_rows(log_size, sizes.pairs - 1 - j).0, log_size)
    };
    let (columns, log_size) = sources.gate;
    for j in 0..blinding.gate.claims {
        let index = converted(log_size, blinding.gate, j);
        values.push((
            zero,
            qm31([cell(columns, 1, index), cell(columns, 2, index), zero, zero]),
        ));
    }
    let (columns, log_size) = sources.range;
    for j in 0..blinding.range.claims {
        let index = converted(log_size, blinding.range, j);
        values.push((zero, qm31([cell(columns, 2, index), zero, zero, zero])));
    }
    let (columns, log_size) = sources.xor;
    for j in 0..blinding.xor.claims {
        let index = converted(log_size, blinding.xor, j);
        values.push((
            zero,
            qm31(std::array::from_fn(|i| cell(columns, 2 + i, index))),
        ));
    }
    let (columns, log_size) = sources.table;
    for j in 0..blinding.table.claims {
        let row = TABLE_ENTRIES + 2 * (blinding.table.pairs - 1 - j);
        let multiplicity = columns[0][storage_index(row, log_size)];
        values.push((
            zero,
            qm31([
                M31::from_u32_unchecked(negate(multiplicity)),
                zero,
                zero,
                zero,
            ]),
        ));
    }
    let (columns, log_size) = sources.sha;
    let index = converted(log_size, blinding.sha, 0);
    let words = [sha512::COL_A, sha512::COL_E, sha512::COL_W];
    for batch in 0..sha512::N_SLOTS / sha512::LOGUP_BATCH {
        let slot = batch * sha512::LOGUP_BATCH;
        let first = words[slot / 4] + 16 * (3 - slot % 4);
        let limb = (0..16).fold(M31::from(0_u32), |acc, bit| {
            acc + cell(columns, first + bit, index) * M31::from(1_u32 << bit)
        });
        let random = sha512::RANDOM_NUMERATOR_COLUMN + 4 * batch;
        let numerator = qm31(std::array::from_fn(|i| cell(columns, random + i, index)));
        values.push((limb, numerator));
    }
    let (columns, log_size) = sources.keccak;
    let index = converted(log_size, blinding.keccak, 0);
    for batch in 0..keccak::N_BATCHES {
        let slot = batch * keccak::LOGUP_BATCH;
        let value = cell(columns, keccak::COL_ACC + slot, index);
        let random = keccak::RANDOM_NUMERATOR_COLUMN + 4 * batch;
        values.push((
            value,
            qm31(std::array::from_fn(|i| cell(columns, random + i, index))),
        ));
    }
    claim_entries(blinding)
        .into_iter()
        .zip(values)
        .map(
            |((relation, added, removed), (value, numerator))| ClaimFraction {
                relation,
                added,
                removed,
                value,
                numerator,
            },
        )
        .collect()
}

pub(crate) fn sink_log_size(blinding: &Blinding) -> u32 {
    let rows = 2 * claim_entries(blinding).len() + blinding.sink.rows();
    rows.next_power_of_two().ilog2()
}

fn minus_one() -> u32 {
    negate(1)
}

pub(crate) fn sink_preprocessed(blinding: &Blinding) -> Columns {
    let log_size = sink_log_size(blinding);
    let mut out = vec![vec![0_u32; 1 << log_size]; SINK_PREPROCESSED.len()];
    let mut set =
        |column: usize, row: usize, value: u32| out[column][storage_index(row, log_size)] = value;
    for (index, (relation, added, removed)) in claim_entries(blinding).into_iter().enumerate() {
        for (row, address, sign) in [(2 * index, added, minus_one()), (2 * index + 1, removed, 1)] {
            set(0, row, relation);
            set(1, row, address);
            set(2, row, sign);
        }
    }
    let sizes = blinding.sink;
    for pair in 0..sizes.pairs {
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        for (row, sign) in [(added_row, 1), (removed_row, minus_one())] {
            set(0, row, GATE_RELATION_ID);
            set(1, row, SINK_PAIR_ADDRESS + sizes.pair_address(pair) as u32);
            set(2, row, sign);
        }
    }
    out
}

pub(crate) fn sink_base(
    fractions: &[ClaimFraction],
    seed: &[u8; 32],
    blinding: &Blinding,
) -> Columns {
    let log_size = sink_log_size(blinding);
    let rows = 1_usize << log_size;
    let mut out = vec![vec![0_u32; rows]; SINK_BASE_COLUMNS];
    let mut set =
        |column: usize, row: usize, value: u32| out[column][storage_index(row, log_size)] = value;
    for (index, fraction) in fractions.iter().enumerate() {
        let cells = fraction.numerator.to_m31_array();
        for row in [2 * index, 2 * index + 1] {
            set(0, row, fraction.value.0);
            for (column, coordinate) in cells.iter().enumerate() {
                set(1 + column, row, coordinate.0);
            }
        }
    }
    let base = 2 * fractions.len();
    let sizes = blinding.sink;
    let count = SINK_BASE_COLUMNS * sizes.base_rows + 4 * sizes.pairs;
    let random = blinding_values(b"TSP2/NATIVE-SINK/BLINDING", seed, count);
    let (cells, pairs) = random.split_at(SINK_BASE_COLUMNS * sizes.base_rows);
    for (row, values) in cells.chunks_exact(SINK_BASE_COLUMNS).enumerate() {
        for (column, &value) in values.iter().enumerate() {
            set(column, base + row, value);
        }
    }
    for (pair, values) in pairs.chunks_exact(4).enumerate() {
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        for row in [added_row, removed_row] {
            for (column, &value) in values.iter().enumerate() {
                set(1 + column, row, value);
            }
        }
    }
    out
}

fn packed(column: &Evaluation, vec_row: usize) -> PackedM31 {
    column.values.data[vec_row]
}

pub(crate) fn sink_interaction(
    log_size: u32,
    base: &[Evaluation],
    preprocessed: &[Evaluation],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    logup(log_size, lookup_elements, 1, 1, |vec_row, _| {
        let cells = std::array::from_fn(|i| packed(&base[1 + i], vec_row));
        let numerator =
            PackedSecureField::from_packed_m31s(cells) * packed(&preprocessed[2], vec_row);
        let zero = PackedM31::broadcast(M31::from(0_u32));
        let entry = [
            packed(&preprocessed[0], vec_row),
            packed(&preprocessed[1], vec_row),
            packed(&base[0], vec_row),
            zero,
        ];
        (numerator, entry)
    })
}

/// Cancels the fractions of the converted pairs of all other components.
pub(crate) struct SinkEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for SinkEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [relation, address, sign] =
            SINK_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let [value, c0, c1, c2, c3] = std::array::from_fn(|_| eval.next_trace_mask());
        let none = || E::F::from(M31::from(0_u32));
        let numerator = E::combine_ef([c0, c1, c2, c3]) * sign;
        let fractions = [(
            numerator,
            [relation, address, value, none(), none(), none()],
        )];
        add_fractions(&mut eval, &self.lookups, &fractions, 1);
        eval
    }
}
