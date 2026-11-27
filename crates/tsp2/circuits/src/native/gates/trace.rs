use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::fields::{
        m31::{BaseField, M31},
        qm31::SecureField,
    },
    prover::{
        backend::simd::{
            SimdBackend,
            m31::{LOG_N_LANES, PackedM31},
            qm31::PackedSecureField,
        },
        poly::{BitReversedOrder, circle::CircleEvaluation},
    },
};
use stwo_constraint_framework::{LogupTraceGenerator, Relation};

use super::{
    NO_WIRE,
    air::{
        GATE_BASE_COLUMNS, GATE_PREPROCESSED, RANGE_BASE_COLUMNS, RANGE_PREPROCESSED,
        TABLE_PREPROCESSED, TABLE_RELATION_ID, XOR_BASE_COLUMNS, XOR_PREPROCESSED,
        XOR_RUNNING_SIGN_COLUMN,
    },
    claims::{
        GATE_CLAIM_ADDRESS, RANGE_CLAIM_ADDRESS, TABLE_CLAIM_ENTRY, XOR_CLAIM_ADDRESS,
        removed_address,
    },
    layout::{
        GATE_BLINDING_ADDRESS, Layout, RANGE_BLINDING_ADDRESS, TABLE_BLINDING_RELATION_ID,
        TABLE_ENTRIES, TABLE_RESERVED_ENTRY, XOR_BLINDING_ADDRESS,
    },
    one, zero,
};
use crate::native::sha512::{
    GATE_RELATION_ID, blinding_values, negate, trace_storage_index as storage_index,
};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;
type Columns = Vec<Vec<u32>>;

fn columns(count: usize, log_size: u32) -> Columns {
    vec![vec![0_u32; 1 << log_size]; count]
}

fn set(columns: &mut [Vec<u32>], column: usize, row: usize, log_size: u32, value: u32) {
    columns[column][storage_index(row, log_size)] = value;
}

fn minus_one() -> u32 {
    (zero() - one()).0
}

pub(crate) fn gate_preprocessed(layout: &Layout) -> Columns {
    let log_size = layout.gate_log();
    let mut out = columns(GATE_PREPROCESSED.len(), log_size);
    for (row, (gate, numerators)) in layout.rows.iter().zip(&layout.numerators).enumerate() {
        let index = storage_index(row, log_size);
        let selectors = [gate.m, gate.l, gate.r, gate.o, gate.k];
        for (column, value) in selectors.iter().enumerate() {
            out[column][index] = value.0;
        }
        for slot in 0..3 {
            if gate.wires[slot] != NO_WIRE {
                out[5 + slot][index] = gate.wires[slot];
            }
            out[8 + slot][index] = numerators[slot].0;
        }
    }
    let sizes = layout.blinding.gate;
    for pair in 0..sizes.pairs {
        let address = GATE_BLINDING_ADDRESS + sizes.pair_address(pair) as u32;
        let removed = removed_address(address, pair, sizes, GATE_CLAIM_ADDRESS);
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        let rows = [(added_row, 1, address), (removed_row, minus_one(), removed)];
        for (row, sign, address) in rows {
            set(&mut out, 5, row, log_size, address);
            set(&mut out, 11, row, log_size, sign);
        }
    }
    out
}

pub(crate) fn gate_base(layout: &Layout, wires: &[M31], seed: &[u8; 32]) -> Columns {
    let log_size = layout.gate_log();
    let mut out = columns(GATE_BASE_COLUMNS, log_size);
    for (row, gate) in layout.rows.iter().enumerate() {
        let index = storage_index(row, log_size);
        for (slot, &wire) in gate.wires.iter().enumerate().take(3) {
            if wire == NO_WIRE {
                continue;
            }
            let source = if wire < layout.n_wires {
                wire
            } else {
                gate.wires[0]
            };
            out[slot][index] = wires[source as usize].0;
        }
    }
    let rows = 1_usize << log_size;
    let sizes = layout.blinding.gate;
    let cells = GATE_BASE_COLUMNS * sizes.base_rows + 2 * sizes.pairs;
    let random = blinding_values(b"TSP2/NATIVE-GATE/BLINDING", seed, cells);
    let (base, pairs) = random.split_at(GATE_BASE_COLUMNS * sizes.base_rows);
    let first = rows - sizes.rows();
    for (row, cells) in base.chunks_exact(GATE_BASE_COLUMNS).enumerate() {
        for (column, &cell) in cells.iter().enumerate() {
            set(&mut out, column, first + row, log_size, cell);
        }
    }
    for (pair, cells) in pairs.chunks_exact(2).enumerate() {
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        for row in [added_row, removed_row] {
            set(&mut out, 1, row, log_size, cells[0]);
            set(&mut out, 2, row, log_size, cells[1]);
        }
    }
    out
}

pub(crate) fn range_preprocessed(layout: &Layout) -> Columns {
    let log_size = layout.range_log();
    let mut out = columns(RANGE_PREPROCESSED.len(), log_size);
    for (row, &wire) in layout.ranges.iter().enumerate() {
        set(&mut out, 0, row, log_size, wire);
        set(&mut out, 1, row, log_size, 1);
    }
    let sizes = layout.blinding.range;
    for pair in 0..sizes.pairs {
        let address = RANGE_BLINDING_ADDRESS + sizes.pair_address(pair) as u32;
        let removed = removed_address(address, pair, sizes, RANGE_CLAIM_ADDRESS);
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        let rows = [(added_row, 1, address), (removed_row, minus_one(), removed)];
        for (row, sign, address) in rows {
            set(&mut out, 0, row, log_size, address);
            set(&mut out, 2, row, log_size, sign);
        }
    }
    out
}

/// With `strict`, a value outside its range is refused; without, it is written as it is, which plays a
/// cheating prover: the byte table then lacks its lookup, and the verifier rejects.
pub(crate) fn range_base(
    layout: &Layout,
    wires: &[M31],
    seed: &[u8; 32],
    strict: bool,
) -> Result<Columns, String> {
    let log_size = layout.range_log();
    let mut out = columns(RANGE_BASE_COLUMNS, log_size);
    for (row, &wire) in layout.ranges.iter().enumerate() {
        let value = wires[wire as usize].0;
        if strict && value >= 1 << 16 {
            return Err(format!("wire {wire} is not a 16-bit value"));
        }
        set(&mut out, 0, row, log_size, value & 0xff);
        set(&mut out, 1, row, log_size, value >> 8);
    }
    let rows = 1_usize << log_size;
    let sizes = layout.blinding.range;
    let cells = RANGE_BASE_COLUMNS * sizes.base_rows + sizes.pairs;
    let random = blinding_values(b"TSP2/NATIVE-RANGE/BLINDING", seed, cells);
    let (base, pairs) = random.split_at(RANGE_BASE_COLUMNS * sizes.base_rows);
    let first = rows - sizes.rows();
    for (row, cells) in base.chunks_exact(RANGE_BASE_COLUMNS).enumerate() {
        for (column, &cell) in cells.iter().enumerate() {
            set(&mut out, column, first + row, log_size, cell);
        }
    }
    for (pair, &cell) in pairs.iter().enumerate() {
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        set(&mut out, 2, added_row, log_size, cell);
        set(&mut out, 2, removed_row, log_size, cell);
    }
    Ok(out)
}

pub(crate) fn xor_preprocessed(layout: &Layout) -> Columns {
    let log_size = layout.xor_log();
    let running_pairs = layout.blinding.xor_running_pairs;
    let mut out = columns(
        XOR_PREPROCESSED.len() + usize::from(running_pairs > 0),
        log_size,
    );
    for (row, xor) in layout.xors.iter().enumerate() {
        set(&mut out, 0, row, log_size, xor.inputs[0]);
        set(&mut out, 1, row, log_size, xor.inputs[1]);
        set(&mut out, 2, row, log_size, xor.out);
        set(&mut out, 3, row, log_size, 1);
    }
    let sizes = layout.blinding.xor;
    for pair in 0..sizes.pairs {
        let address = XOR_BLINDING_ADDRESS + sizes.pair_address(pair) as u32;
        let removed = removed_address(address, pair, sizes, XOR_CLAIM_ADDRESS);
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        let rows = [(added_row, 1, address), (removed_row, minus_one(), removed)];
        let sign_column = if pair < running_pairs {
            XOR_RUNNING_SIGN_COLUMN
        } else {
            4
        };
        for (row, sign, address) in rows {
            set(&mut out, 0, row, log_size, address);
            set(&mut out, sign_column, row, log_size, sign);
        }
    }
    out
}

/// With `strict`, a row whose words are not 16-bit values or whose output is not their xor is refused;
/// without, it is written as it is, see [`range_base`].
pub(crate) fn xor_base(
    layout: &Layout,
    wires: &[M31],
    seed: &[u8; 32],
    strict: bool,
) -> Result<Columns, String> {
    let log_size = layout.xor_log();
    let mut out = columns(XOR_BASE_COLUMNS, log_size);
    for (row, xor) in layout.xors.iter().enumerate() {
        let (a, b, c) = (
            wires[xor.inputs[0] as usize].0,
            wires[xor.inputs[1] as usize].0,
            wires[xor.out as usize].0,
        );
        if strict && (a >= 1 << 16 || b >= 1 << 16 || c != a ^ b) {
            return Err(format!("xor row {row} does not hold"));
        }
        for (column, value) in [a & 0xff, a >> 8, b & 0xff, b >> 8, c & 0xff, c >> 8]
            .into_iter()
            .enumerate()
        {
            set(&mut out, column, row, log_size, value);
        }
    }
    let rows = 1_usize << log_size;
    let sizes = layout.blinding.xor;
    let cells = XOR_BASE_COLUMNS * sizes.base_rows + 4 * sizes.pairs;
    let random = blinding_values(b"TSP2/NATIVE-XOR/BLINDING", seed, cells);
    let (base, pairs) = random.split_at(XOR_BASE_COLUMNS * sizes.base_rows);
    let first = rows - sizes.rows();
    for (row, cells) in base.chunks_exact(XOR_BASE_COLUMNS).enumerate() {
        for (column, &cell) in cells.iter().enumerate() {
            set(&mut out, column, first + row, log_size, cell);
        }
    }
    for (pair, cells) in pairs.chunks_exact(4).enumerate() {
        let (added_row, removed_row) = sizes.pair_rows(log_size, pair);
        for row in [added_row, removed_row] {
            for (index, &cell) in cells.iter().enumerate() {
                set(&mut out, 2 + index, row, log_size, cell);
            }
        }
    }
    Ok(out)
}

pub(crate) fn table_preprocessed(layout: &Layout) -> Columns {
    let log_size = layout.table_log();
    let mut out = columns(TABLE_PREPROCESSED.len(), log_size);
    for row in 0..1 << log_size {
        let relation = if row < TABLE_ENTRIES {
            TABLE_RELATION_ID
        } else {
            TABLE_BLINDING_RELATION_ID
        };
        set(&mut out, 0, row, log_size, relation);
    }
    for row in 0..TABLE_ENTRIES {
        let (x, y) = ((row & 0xff) as u32, (row >> 8) as u32);
        set(&mut out, 1, row, log_size, x);
        set(&mut out, 2, row, log_size, y);
        set(&mut out, 3, row, log_size, x ^ y);
    }
    let sizes = layout.blinding.table;
    for pair in 0..sizes.pairs {
        let entry = TABLE_RESERVED_ENTRY + sizes.pair_address(pair) as u32;
        let removed = removed_address(entry, pair, sizes, TABLE_CLAIM_ENTRY);
        set(&mut out, 1, TABLE_ENTRIES + 2 * pair, log_size, entry);
        set(&mut out, 1, TABLE_ENTRIES + 2 * pair + 1, log_size, removed);
    }
    out
}

pub(crate) fn table_base(layout: &Layout, wires: &[M31], seed: &[u8; 32]) -> Columns {
    let log_size = layout.table_log();
    let mut counts = vec![0_u32; TABLE_ENTRIES];
    // A byte above 255 has no entry; only a cheating prover writes one, and its lookup then fails.
    let mut count = |x: u32, y: u32| {
        if x < 1 << 8 && y < 1 << 8 {
            counts[(x + (y << 8)) as usize] += 1;
        }
    };
    for &wire in &layout.ranges {
        let value = wires[wire as usize].0;
        count(value & 0xff, 0);
        count(value >> 8, 0);
    }
    for xor in &layout.xors {
        let (a, b) = (
            wires[xor.inputs[0] as usize].0,
            wires[xor.inputs[1] as usize].0,
        );
        count(a & 0xff, b & 0xff);
        count(a >> 8, b >> 8);
    }
    let mut out = columns(1, log_size);
    for (row, &value) in counts.iter().enumerate() {
        set(&mut out, 0, row, log_size, value);
    }
    let random = blinding_values(
        b"TSP2/NATIVE-TABLE/BLINDING",
        seed,
        layout.blinding.table.pairs,
    );
    for (pair, &cell) in random.iter().enumerate() {
        set(&mut out, 0, TABLE_ENTRIES + 2 * pair, log_size, cell);
        set(
            &mut out,
            0,
            TABLE_ENTRIES + 2 * pair + 1,
            log_size,
            negate(cell),
        );
    }
    out
}

fn packed(column: &Evaluation, vec_row: usize) -> PackedM31 {
    column.values.data[vec_row]
}

fn broadcast(value: u32) -> PackedM31 {
    PackedM31::broadcast(M31::from(value))
}

/// Writes the LogUp columns; `fraction` gives a slot's numerator and entry
/// `[relation, a, b, c, 0, 0]` for one packed row.
pub(crate) fn logup(
    log_size: u32,
    lookup_elements: &CommonLookupElements,
    n_slots: usize,
    batch_size: usize,
    fraction: impl Fn(usize, usize) -> (PackedSecureField, [PackedM31; 4]),
) -> (Vec<Evaluation>, SecureField) {
    let mut generator = LogupTraceGenerator::new(log_size);
    let none = broadcast(0);
    for batch in (0..n_slots).step_by(batch_size) {
        let mut column = generator.new_col();
        for vec_row in 0..1 << (log_size - LOG_N_LANES) {
            let mut numerator = PackedSecureField::broadcast(SecureField::from(zero()));
            let mut denominator = PackedSecureField::broadcast(SecureField::from(one()));
            for slot in batch..(batch + batch_size).min(n_slots) {
                let (slot_numerator, [relation, a, b, c]) = fraction(vec_row, slot);
                let entry = [relation, a, b, c, none, none];
                let denom: PackedSecureField =
                    Relation::<PackedM31, PackedSecureField>::combine(lookup_elements, &entry);
                numerator = numerator * denom + slot_numerator * denominator;
                denominator *= denom;
            }
            column.write_frac(vec_row, numerator, denominator);
        }
        column.finalize_col();
    }
    generator.finalize_last()
}

pub(crate) fn gate_interaction(
    layout: &Layout,
    base: &[Evaluation],
    preprocessed: &[Evaluation],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    logup(layout.gate_log(), lookup_elements, 3, 3, |vec_row, slot| {
        let value = packed(&base[slot], vec_row);
        let address = packed(&preprocessed[5 + slot], vec_row);
        let mut numerator: PackedSecureField = packed(&preprocessed[8 + slot], vec_row).into();
        if slot == 0 {
            let cells = [
                packed(&base[1], vec_row),
                packed(&base[2], vec_row),
                broadcast(0),
                broadcast(0),
            ];
            let random = PackedSecureField::from_packed_m31s(cells);
            numerator += random * packed(&preprocessed[11], vec_row);
        }
        (
            numerator,
            [broadcast(GATE_RELATION_ID), address, value, broadcast(0)],
        )
    })
}

pub(crate) fn range_interaction(
    layout: &Layout,
    base: &[Evaluation],
    preprocessed: &[Evaluation],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    logup(
        layout.range_log(),
        lookup_elements,
        3,
        3,
        |vec_row, slot| {
            let (lo, hi) = (packed(&base[0], vec_row), packed(&base[1], vec_row));
            let active = packed(&preprocessed[1], vec_row);
            if slot == 0 {
                let value = lo + hi * broadcast(1 << 8);
                let numerator =
                    active + packed(&preprocessed[2], vec_row) * packed(&base[2], vec_row);
                let address = packed(&preprocessed[0], vec_row);
                return (
                    numerator.into(),
                    [broadcast(GATE_RELATION_ID), address, value, broadcast(0)],
                );
            }
            let byte = if slot == 1 { lo } else { hi };
            (
                active.into(),
                [broadcast(TABLE_RELATION_ID), byte, broadcast(0), byte],
            )
        },
    )
}

pub(crate) fn xor_interaction(
    layout: &Layout,
    base: &[Evaluation],
    preprocessed: &[Evaluation],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    let n_slots = 5 + usize::from(layout.blinding.xor_running_pairs > 0);
    logup(
        layout.xor_log(),
        lookup_elements,
        n_slots,
        3,
        |vec_row, slot| {
            let cell = |column: usize| packed(&base[column], vec_row);
            let active = packed(&preprocessed[3], vec_row);
            if slot == 5 {
                let random =
                    PackedSecureField::from_packed_m31s([cell(2), cell(3), cell(4), cell(5)]);
                let numerator = random * packed(&preprocessed[XOR_RUNNING_SIGN_COLUMN], vec_row);
                let value = cell(0) + cell(1) * broadcast(1 << 8);
                let address = packed(&preprocessed[0], vec_row);
                return (
                    numerator,
                    [broadcast(GATE_RELATION_ID), address, value, broadcast(0)],
                );
            }
            if slot < 3 {
                let value = cell(2 * slot) + cell(2 * slot + 1) * broadcast(1 << 8);
                let address = packed(&preprocessed[slot], vec_row);
                let mut numerator: PackedSecureField = active.into();
                if slot == 0 {
                    let random =
                        PackedSecureField::from_packed_m31s([cell(2), cell(3), cell(4), cell(5)]);
                    numerator += random * packed(&preprocessed[4], vec_row);
                }
                return (
                    numerator,
                    [broadcast(GATE_RELATION_ID), address, value, broadcast(0)],
                );
            }
            let byte = slot - 3;
            (
                active.into(),
                [
                    broadcast(TABLE_RELATION_ID),
                    cell(byte),
                    cell(2 + byte),
                    cell(4 + byte),
                ],
            )
        },
    )
}

pub(crate) fn table_interaction(
    layout: &Layout,
    base: &[Evaluation],
    preprocessed: &[Evaluation],
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    logup(layout.table_log(), lookup_elements, 1, 1, |vec_row, _| {
        let numerator = broadcast(0) - packed(&base[0], vec_row);
        let [relation, x, y, z] = [0, 1, 2, 3].map(|column| packed(&preprocessed[column], vec_row));
        (numerator.into(), [relation, x, y, z])
    })
}
