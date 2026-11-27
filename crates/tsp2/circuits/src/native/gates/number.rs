use std::collections::{HashMap, HashSet};

use super::{
    Affine, GateProgram, MultisetRow, NO_WIRE, Origin, Row, XorRow,
    digits::{Composite, DigitAtom, DigitCertificate},
    simplify::{Pin, Wires},
    zero,
};
use crate::{
    native::keccak::{KeccakCallTopology, LANES},
    native::sha512::Sha512CallTopology,
};

pub(super) struct Lowered {
    pub(super) ranges: Vec<u32>,
    pub(super) xors: Vec<XorRow>,
    pub(super) multisets: Vec<MultisetRow>,
    pub(super) sha: Vec<Vec<u32>>,
    pub(super) keccak: Vec<Vec<u32>>,
    pub(super) public: Vec<[Affine; 4]>,
}

pub(super) fn distinct(rows: Vec<Row>) -> Vec<Row> {
    let key = |row: &Row| {
        let [a, b, c] = row.wires;
        [row.m.0, row.l.0, row.r.0, row.o.0, row.k.0, a, b, c]
    };
    let mut seen = HashSet::with_capacity(rows.len());
    rows.into_iter()
        .filter(|row| seen.insert(key(row)))
        .collect()
}

/// Drops rows that only define a wire nothing else reads.
pub(super) fn eliminate(rows: Vec<Row>, wires: &Wires) -> (Vec<Row>, Vec<(u32, Row)>) {
    let mut counts = vec![0_u32; wires.count()];
    let mut row_sets = vec![0_u32; wires.count()];
    for (index, row) in rows.iter().enumerate() {
        for &wire in row.wires.iter().filter(|&&wire| wire != NO_WIRE) {
            counts[wire as usize] += 1;
            row_sets[wire as usize] ^= index as u32;
        }
    }
    let removable = |wire: u32, counts: &[u32]| {
        counts[wire as usize] == 1 && wires.pins[wire as usize] == Pin::Free
    };
    let mut work: Vec<u32> = (0..wires.count() as u32)
        .filter(|&w| removable(w, &counts))
        .collect();
    let mut alive = vec![true; rows.len()];
    let mut removed = Vec::new();
    while let Some(wire) = work.pop() {
        if !removable(wire, &counts) {
            continue;
        }
        let index = row_sets[wire as usize] as usize;
        let row = rows[index];
        let linear = (row.wires[2] == wire && row.o != zero())
            || (row.m == zero()
                && ((row.wires[0] == wire && row.l != zero())
                    || (row.wires[1] == wire && row.r != zero())));
        if !linear {
            continue;
        }
        alive[index] = false;
        removed.push((wire, row));
        for &other in row.wires.iter().filter(|&&other| other != NO_WIRE) {
            counts[other as usize] -= 1;
            row_sets[other as usize] ^= index as u32;
            if removable(other, &counts) {
                work.push(other);
            }
        }
    }
    let kept = rows
        .into_iter()
        .zip(alive)
        .filter_map(|(row, keep)| keep.then_some(row))
        .collect();
    (kept, removed)
}

struct Numbering {
    addresses: Vec<u32>,
    origins: Vec<Origin>,
    wires: Wires,
}

impl Numbering {
    fn number(&mut self, wire: u32) -> u32 {
        let root = self.wires.find(wire);
        assert!(root.is_wire(), "a pinned wire stays at its own address");
        self.number_root(root.wire)
    }

    fn number_root(&mut self, root: u32) -> u32 {
        if self.addresses[root as usize] == NO_WIRE {
            self.addresses[root as usize] = self.origins.len() as u32;
            self.origins.push(self.wires.origins[root as usize]);
        }
        self.addresses[root as usize]
    }

    fn slot(&mut self, wire: u32) -> u32 {
        if wire == NO_WIRE {
            NO_WIRE
        } else {
            self.number(wire)
        }
    }

    fn form(&mut self, form: Affine) -> Affine {
        let form = self.wires.resolve(form);
        if form.is_constant() {
            return form;
        }
        Affine {
            wire: self.number_root(form.wire),
            ..form
        }
    }

    fn row(&mut self, row: &Row) -> Row {
        Row {
            wires: row.wires.map(|wire| self.slot(wire)),
            ..*row
        }
    }
}

/// The wires and rows of a lowering once nothing simplifies any further.
pub(super) struct Settled {
    pub(super) wires: Wires,
    pub(super) forms: Vec<Affine>,
    pub(super) wide: HashMap<u32, [Affine; 3]>,
    pub(super) rows: Vec<Row>,
    pub(super) definitions: Vec<(u32, Row)>,
    pub(super) digits: (DigitCertificate, Vec<Composite>),
}

/// Gives every remaining root wire an address, in the order the components and
/// rows first read it, so that the wires the proof commits come first.
pub(super) fn finish(settled: Settled, lowered: Lowered) -> Result<GateProgram, String> {
    let Settled {
        wires,
        forms,
        wide,
        rows,
        definitions,
        digits,
    } = settled;
    let mut numbering = Numbering {
        addresses: vec![NO_WIRE; wires.count()],
        origins: Vec::new(),
        wires,
    };
    let Lowered {
        ranges,
        xors,
        multisets,
        sha,
        keccak,
        public,
    } = lowered;
    let keccak: Vec<KeccakCallTopology> = keccak
        .iter()
        .map(|call| {
            let bases: Vec<u32> = call.iter().map(|&wire| numbering.number(wire)).collect();
            KeccakCallTopology {
                input_base: bases[0],
                output_base: bases[4 * LANES],
            }
        })
        .collect();
    let sha: Vec<Sha512CallTopology> = sha
        .iter()
        .map(|call| {
            let mut address = |index: usize| numbering.number(call[index]);
            Sha512CallTopology {
                state_in: std::array::from_fn(|w| std::array::from_fn(|k| address(4 * w + k))),
                block: std::array::from_fn(|w| std::array::from_fn(|k| address(32 + 4 * w + k))),
                state_out: std::array::from_fn(|w| {
                    std::array::from_fn(|k| address(96 + 4 * w + k))
                }),
            }
        })
        .collect();
    let rows: Vec<Row> = rows.iter().map(|row| numbering.row(row)).collect();
    let ranges = ranges.iter().map(|&wire| numbering.number(wire)).collect();
    let xors = xors
        .iter()
        .map(|row| XorRow {
            inputs: row.inputs.map(|wire| numbering.slot(wire)),
            out: numbering.number(row.out),
        })
        .collect();
    let multisets = multisets
        .iter()
        .map(|row| MultisetRow {
            inputs: row
                .inputs
                .iter()
                .map(|&wire| numbering.number(wire))
                .collect(),
            outputs: row
                .outputs
                .iter()
                .map(|&wire| numbering.number(wire))
                .collect(),
        })
        .collect();
    let public = public
        .iter()
        .map(|form| form.map(|coordinate| numbering.form(coordinate)))
        .collect();
    let n_live = numbering.origins.len() as u32;
    let forms: Vec<Affine> = forms.iter().map(|&form| numbering.form(form)).collect();
    let wide = wide
        .iter()
        .map(|(&var, rest)| (var, rest.map(|coordinate| numbering.form(coordinate))))
        .collect();
    let definitions = definitions
        .iter()
        .map(|(wire, row)| (numbering.number(*wire), numbering.row(row)))
        .collect();
    let (certificate, composites) = digits;
    let atoms = certificate
        .atoms
        .iter()
        .map(|atom| DigitAtom {
            wire: numbering.number(atom.wire),
            digits: atom
                .digits
                .iter()
                .map(|&digit| numbering.number(digit))
                .collect(),
            scaled: atom.scaled.map(|wire| numbering.number(wire)),
        })
        .collect();
    let expansions = certificate
        .expansions
        .iter()
        .map(|(wire, terms)| {
            let terms = terms
                .iter()
                .map(|&(bit, exponent)| (numbering.number(bit), exponent))
                .collect();
            (numbering.number(*wire), terms)
        })
        .collect();
    let steps = certificate
        .steps
        .iter()
        .map(|(wire, row)| (numbering.number(*wire), numbering.row(row)))
        .collect();
    let removed = certificate
        .removed
        .iter()
        .map(|row| numbering.row(row))
        .collect();
    let digits = DigitCertificate {
        atoms,
        expansions,
        steps,
        removed,
    };
    let composites = composites
        .iter()
        .map(|composite| Composite {
            target: numbering.number(composite.target),
            terms: composite
                .terms
                .iter()
                .map(|&(wire, factor)| (numbering.number(wire), factor))
                .collect(),
        })
        .collect();
    let n_addresses = numbering.origins.len() as u32;
    Ok(GateProgram {
        rows,
        ranges,
        xors,
        multisets,
        sha,
        keccak,
        public,
        n_addresses,
        n_live,
        origins: numbering.origins,
        forms,
        wide,
        definitions,
        digits,
        composites,
    })
}
