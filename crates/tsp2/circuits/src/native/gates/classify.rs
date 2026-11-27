use std::collections::BTreeMap;

use stwo::core::fields::qm31::QM31;

use super::{Affine, GateProgram, NO_WIRE, Row, one, zero};

/// One coordinate of a variable: `Z` zero, `C` another constant, `W` a wire.
fn shape(form: &[Affine; 4]) -> String {
    form.iter()
        .map(
            |coordinate| match (coordinate.is_constant(), coordinate.offset == zero()) {
                (true, true) => 'Z',
                (true, false) => 'C',
                (false, _) => 'W',
            },
        )
        .collect()
}

fn row_shape(row: &Row) -> String {
    let wires = row.wires.iter().filter(|&&wire| wire != NO_WIRE).count();
    let distinct = wires - usize::from(row.wires[0] == row.wires[1] && row.wires[0] != NO_WIRE);
    let kind = if row.m == zero() { "linear" } else { "product" };
    let coefficient = |value| match value {
        v if v == zero() => '0',
        v if v == one() => '1',
        v if v == zero() - one() => '-',
        _ => 'k',
    };
    let shape: String = [row.m, row.l, row.r, row.o, row.k]
        .into_iter()
        .map(coefficient)
        .collect();
    format!("{kind} {distinct} wires {shape}")
}

/// Counts the rows by their kind and coefficients.
pub(crate) fn row_shapes(program: &GateProgram) -> Vec<(u64, String)> {
    let mut shapes: BTreeMap<String, u64> = BTreeMap::new();
    for row in &program.rows {
        *shapes.entry(row_shape(row)).or_default() += 1;
    }
    let mut shapes: Vec<(u64, String)> = shapes
        .into_iter()
        .map(|(shape, count)| (count, shape))
        .collect();
    shapes.sort_unstable_by(|a, b| b.cmp(a));
    shapes
}

/// How often wires occur in rows, capped at eight.
pub(crate) fn wire_occurrences(program: &GateProgram) -> [u64; 9] {
    let mut counts = vec![0_u32; program.n_addresses as usize];
    for row in &program.rows {
        for &wire in row.wires.iter().filter(|&&wire| wire != NO_WIRE) {
            counts[wire as usize] += 1;
        }
    }
    let mut histogram = [0_u64; 9];
    for count in counts {
        histogram[count.min(8) as usize] += 1;
    }
    histogram
}

/// Counts the variables by shape. Together with the honest values this names
/// every variable that is not a plain M31 wire.
pub(crate) fn wide_shapes(program: &GateProgram, values: &[QM31]) -> BTreeMap<String, (u64, u64)> {
    let mut shapes: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (var, value) in values.iter().enumerate().take(program.forms.len()) {
        let entry = shapes.entry(shape(&program.form(var as u32))).or_default();
        let [_, b, c, d] = value.to_m31_array().map(|coordinate| coordinate.0);
        entry.0 += 1;
        entry.1 += u64::from(b != 0 || c != 0 || d != 0);
    }
    shapes
}
