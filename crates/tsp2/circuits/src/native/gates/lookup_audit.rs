//! Checks lookup invariants in the preprocessed columns bound by the verifier key.
//! Blinding rows use reserved addresses or the byte-table blinding relation.
//! Ordinary lookups bind XOR triples and balance all occurrences of each wire.

use std::collections::HashMap;

use stwo::prover::backend::Column;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use super::{
    GateProgram,
    air::{TABLE_RELATION_ID, XOR_RUNNING_SIGN_COLUMN},
    layout::TABLE_BLINDING_RELATION_ID,
    statement::{Evaluation, GateStatement},
};
use crate::{
    native::keccak,
    native::sha512::{
        self, BLINDING_ADDRESS_BASE, GATE_RELATION_ID, slot_address_id, slot_numerator_id,
    },
};

const P: u32 = (1 << 31) - 1;
const BYTE: u32 = 1 << 8;

/// The preprocessed cells of every component, each column in the same row order.
pub(super) struct Cells {
    pub(super) gate: Vec<Vec<u32>>,
    pub(super) range: Vec<Vec<u32>>,
    pub(super) xor: Vec<Vec<u32>>,
    pub(super) table: Vec<Vec<u32>>,
    pub(super) sha: HashMap<String, Vec<u32>>,
    pub(super) keccak: HashMap<String, Vec<u32>>,
    pub(super) sink: Vec<Vec<u32>>,
}

fn values(column: &Evaluation) -> Vec<u32> {
    column
        .values
        .to_cpu()
        .into_iter()
        .map(|value| value.0)
        .collect()
}

impl Cells {
    pub(super) fn of(statement: &GateStatement<'_>) -> Self {
        let preprocessed = statement.preprocessed();
        let all = |columns: &[Evaluation]| columns.iter().map(values).collect();
        let named = |columns: &[(PreProcessedColumnId, Evaluation)]| {
            columns
                .iter()
                .map(|(id, column)| (id.id.clone(), values(column)))
                .collect()
        };
        Self {
            gate: all(&preprocessed.gate),
            range: all(&preprocessed.range),
            xor: all(&preprocessed.xor),
            table: all(&preprocessed.table),
            sha: named(&preprocessed.sha),
            keccak: named(&preprocessed.keccak),
            sink: all(&preprocessed.sink),
        }
    }
}

fn reserved(address: u32) -> bool {
    address >= BLINDING_ADDRESS_BASE
}

/// The nonzero numerators at each gate address below the reserved range.
#[derive(Default)]
struct Occurrences(HashMap<u32, Vec<u32>>);

impl Occurrences {
    fn add(&mut self, address: u32, numerator: u32) {
        if numerator != 0 && !reserved(address) {
            self.0.entry(address).or_default().push(numerator);
        }
    }
}

/// Every place where a prover's free choice could reach a constrained tuple.
pub(crate) fn lookup_violations(statement: &GateStatement<'_>) -> Vec<String> {
    violations(statement.program, &Cells::of(statement))
}

pub(super) fn violations(program: &GateProgram, cells: &Cells) -> Vec<String> {
    let mut found = Vec::new();
    let mut occurrences = Occurrences::default();
    let wires = u64::from(program.n_live) + program.multisets.len() as u64;
    if wires > u64::from(BLINDING_ADDRESS_BASE) {
        found.push(format!("{wires} wires reach the reserved addresses"));
    }

    let gate = &cells.gate;
    for row in 0..gate[0].len() {
        if gate[11][row] != 0 && !reserved(gate[5][row]) {
            found.push(format!(
                "gate row {row} adds a random numerator at address {}",
                gate[5][row]
            ));
        }
        for slot in 0..3 {
            occurrences.add(gate[5 + slot][row], gate[8 + slot][row]);
        }
    }
    let range = &cells.range;
    for row in 0..range[0].len() {
        let (address, active, sign) = (range[0][row], range[1][row], range[2][row]);
        if sign != 0 && !reserved(address) {
            found.push(format!(
                "range row {row} adds a random numerator at address {address}"
            ));
        }
        if active > 1 {
            found.push(format!("range row {row} looks up {active} times"));
        }
        occurrences.add(address, active);
    }
    let xor = &cells.xor;
    for row in 0..xor[0].len() {
        let running = xor
            .get(XOR_RUNNING_SIGN_COLUMN)
            .is_some_and(|column| column[row] != 0);
        if (xor[4][row] != 0 || running) && !reserved(xor[0][row]) {
            found.push(format!(
                "xor row {row} adds a random numerator at address {}",
                xor[0][row]
            ));
        }
        let active = xor[3][row];
        if active > 1 {
            found.push(format!("xor row {row} looks up {active} times"));
        }
        for slot in 0..3 {
            occurrences.add(xor[slot][row], active);
        }
    }
    let table = &cells.table;
    let mut bytes = 0;
    for row in 0..table[0].len() {
        let [relation, x, y, z] = std::array::from_fn(|column| table[column][row]);
        if relation == TABLE_RELATION_ID {
            if x >= BYTE || y >= BYTE || z != x ^ y {
                found.push(format!(
                    "table row {row} offers ({x}, {y}, {z}) under the byte relation"
                ));
            }
            bytes += 1;
        } else if relation != TABLE_BLINDING_RELATION_ID {
            found.push(format!("table row {row} has the relation {relation}"));
        }
    }
    if bytes != 1 << 16 {
        found.push(format!("the byte relation has {bytes} rows"));
    }
    let sink = &cells.sink;
    for row in 0..sink[0].len() {
        let [relation, address, sign] = std::array::from_fn(|column| sink[column][row]);
        let apart = relation == TABLE_BLINDING_RELATION_ID
            || relation == GATE_RELATION_ID && reserved(address);
        if sign != 0 && !apart {
            found.push(format!(
                "sink row {row} adds a free fraction under relation {relation} at {address}"
            ));
        }
    }

    let sha = |name: &str| &cells.sha[name];
    let blind = sha("native_sha512_blind_sign");
    for slot in 0..sha512::N_SLOTS {
        let (addresses, numerators) = (sha(&slot_address_id(slot)), sha(&slot_numerator_id(slot)));
        for row in 0..blind.len() {
            if slot % sha512::LOGUP_BATCH == 0 && blind[row] != 0 && !reserved(addresses[row]) {
                found.push(format!(
                    "SHA-512 row {row} adds a random numerator at address {}",
                    addresses[row]
                ));
            }
            occurrences.add(addresses[row], numerators[row]);
        }
    }
    let keccak = |name: &str| &cells.keccak[name];
    let (blind, io) = (
        keccak("native_keccak_blind_sign"),
        keccak("native_keccak_io"),
    );
    let (limb, base) = (
        keccak("native_keccak_limb_slot"),
        keccak("native_keccak_base_address"),
    );
    for row in 0..blind.len() {
        for slot in 0..keccak::N_SLOTS {
            let address = ((u64::from(base[row]) + u64::from(limb[row]) + 4 * slot as u64)
                % u64::from(P)) as u32;
            if slot % keccak::LOGUP_BATCH == 0 && blind[row] != 0 && !reserved(address) {
                found.push(format!(
                    "Keccak row {row} adds a random numerator at address {address}"
                ));
            }
            occurrences.add(address, io[row]);
        }
    }
    for form in program
        .public
        .iter()
        .flatten()
        .filter(|form| !form.is_constant())
    {
        occurrences.add(form.wire, 1);
    }

    let minus = |count: usize| P - count as u32;
    let shared = program.n_live..program.n_live + program.multisets.len() as u32;
    let mut addresses: Vec<_> = occurrences.0.into_iter().collect();
    addresses.sort_unstable_by_key(|(address, _)| *address);
    for (address, numerators) in addresses {
        let ones = numerators
            .iter()
            .filter(|&&numerator| numerator == 1)
            .count();
        let others: Vec<u32> = numerators
            .iter()
            .copied()
            .filter(|&numerator| numerator != 1)
            .collect();
        let bound = if shared.contains(&address) {
            others.len() == ones && others.iter().all(|&numerator| numerator == minus(1))
        } else {
            address < program.n_live && ones > 0 && others == [minus(ones)]
        };
        if !bound {
            found.push(format!(
                "address {address} has the numerators {numerators:?}"
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests;
