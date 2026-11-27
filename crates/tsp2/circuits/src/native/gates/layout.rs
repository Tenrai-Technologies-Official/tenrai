use stwo::core::fields::m31::M31;

use super::{GateProgram, NO_WIRE, Row, XorRow, one, zero};
use crate::{native::blinding::Blinding, native::keccak::LANES};

pub(crate) const TABLE_ENTRIES: usize = 1 << 16;

pub(crate) const GATE_BLINDING_ADDRESS: u32 = (1 << 30) + (2 << 26);
pub(crate) const RANGE_BLINDING_ADDRESS: u32 = (1 << 30) + (3 << 26);
pub(crate) const XOR_BLINDING_ADDRESS: u32 = (1 << 30) + (4 << 26);
pub(crate) const TABLE_RESERVED_ENTRY: u32 = 1 << 24;
/// The relation of the table rows past the bytes and of their claims in the sink. A range or xor
/// row looks up the byte relation with cells it chooses itself; if a reserved entry shared that
/// relation, `(2^24 + a, 0, 0)` would pass as a byte, and `256 * 2^24` is 2 in the field.
pub(crate) const TABLE_BLINDING_RELATION_ID: u32 = 1_766_536_093;

const MIN_LOG_SIZE: u32 = 4;

/// Every address of a wire occurs in rows and components; one row slot of each
/// wire carries the negative count, so that all its occurrences must agree.
pub(crate) struct Layout {
    pub(crate) rows: Vec<Row>,
    pub(crate) numerators: Vec<[M31; 3]>,
    pub(crate) ranges: Vec<u32>,
    pub(crate) xors: Vec<XorRow>,
    pub(crate) n_wires: u32,
    pub(crate) blinding: Blinding,
}

fn log_size(rows: usize) -> u32 {
    rows.next_power_of_two().ilog2().max(MIN_LOG_SIZE)
}

impl Layout {
    pub(crate) fn gate_log(&self) -> u32 {
        log_size(self.rows.len() + self.blinding.gate.rows())
    }

    pub(crate) fn range_log(&self) -> u32 {
        log_size(self.ranges.len() + self.blinding.range.rows())
    }

    pub(crate) fn xor_log(&self) -> u32 {
        log_size(self.xors.len() + self.blinding.xor.rows())
    }

    pub(crate) fn table_log(&self) -> u32 {
        log_size(TABLE_ENTRIES + self.blinding.table.rows())
    }
}

struct Occurrences {
    fixed: Vec<u32>,
    gates: Vec<u32>,
    yielded: Vec<bool>,
}

impl Occurrences {
    /// The first row slot of a wire balances all its other occurrences.
    fn numerator(&mut self, wire: u32) -> M31 {
        let index = wire as usize;
        if self.yielded[index] {
            return one();
        }
        self.yielded[index] = true;
        zero() - M31::from(self.fixed[index] + self.gates[index] - 1)
    }
}

fn component_occurrences(program: &GateProgram, ranges: &[u32]) -> Vec<u32> {
    let mut fixed = vec![0_u32; program.n_live as usize];
    let mut count = |wire: u32| fixed[wire as usize] += 1;
    for form in program
        .public
        .iter()
        .flatten()
        .filter(|form| !form.is_constant())
    {
        count(form.wire);
    }
    for call in &program.sha {
        call.state_in
            .iter()
            .chain(&call.block)
            .chain(&call.state_out)
            .flatten()
            .for_each(|&w| count(w));
    }
    for call in &program.keccak {
        for limb in 0..4 * LANES as u32 {
            count(call.input_base + limb);
            count(call.output_base + limb);
        }
    }
    ranges.iter().for_each(|&wire| count(wire));
    for row in &program.xors {
        row.inputs
            .iter()
            .filter(|&&wire| wire != NO_WIRE)
            .for_each(|&wire| count(wire));
        count(row.out);
    }
    fixed
}

pub(crate) fn lay_out(program: &GateProgram) -> Result<Layout, String> {
    lay_out_with(program, Blinding::PRODUCTION)
}

pub(crate) fn lay_out_with(program: &GateProgram, blinding: Blinding) -> Result<Layout, String> {
    if program.xors.iter().any(|row| row.inputs[2] != NO_WIRE) {
        return Err("the xor component takes two inputs".to_owned());
    }
    let mut ranges = program.ranges.clone();
    ranges.sort_unstable();
    ranges.dedup();
    let n_wires = program.n_live as usize;
    let mut occurrences = Occurrences {
        fixed: component_occurrences(program, &ranges),
        gates: vec![0; n_wires],
        yielded: vec![false; n_wires],
    };
    for row in &program.rows {
        for &wire in row.wires.iter().filter(|&&wire| wire != NO_WIRE) {
            occurrences.gates[wire as usize] += 1;
        }
    }
    for multiset in &program.multisets {
        for &wire in multiset.inputs.iter().chain(&multiset.outputs) {
            occurrences.gates[wire as usize] += 1;
        }
    }

    let mut rows = Vec::with_capacity(program.rows.len());
    let mut numerators = Vec::with_capacity(program.rows.len());
    for row in &program.rows {
        rows.push(*row);
        numerators.push(row.wires.map(|wire| {
            if wire == NO_WIRE {
                zero()
            } else {
                occurrences.numerator(wire)
            }
        }));
    }
    let minus = zero() - one();
    for (index, multiset) in program.multisets.iter().enumerate() {
        let shared = program.n_live + index as u32;
        let copies = multiset.inputs.iter().map(|&wire| (wire, minus));
        for (wire, sign) in copies.chain(multiset.outputs.iter().map(|&wire| (wire, one()))) {
            rows.push(Row {
                m: zero(),
                l: one(),
                r: minus,
                o: zero(),
                k: zero(),
                wires: [wire, shared, NO_WIRE],
            });
            numerators.push([occurrences.numerator(wire), sign, zero()]);
        }
    }
    let lonely: Vec<u32> = (0..program.n_live)
        .filter(|&wire| occurrences.gates[wire as usize] == 0)
        .collect();
    for wires in lonely.chunks(3) {
        let mut slots = [NO_WIRE; 3];
        let mut balances = [zero(); 3];
        for (slot, &wire) in wires.iter().enumerate() {
            let uses = occurrences.fixed[wire as usize];
            if uses == 0 {
                return Err(format!("wire {wire} is live but has no occurrence"));
            }
            slots[slot] = wire;
            balances[slot] = zero() - M31::from(uses);
        }
        rows.push(Row {
            m: zero(),
            l: zero(),
            r: zero(),
            o: zero(),
            k: zero(),
            wires: slots,
        });
        numerators.push(balances);
    }
    Ok(Layout {
        rows,
        numerators,
        ranges,
        xors: program.xors.clone(),
        n_wires: program.n_live,
        blinding,
    })
}
