use std::collections::HashMap;

use stwo::core::fields::m31::M31;

use super::{
    NO_WIRE, Origin, Row, one,
    simplify::{Pin, Wires},
    zero,
};

/// Exponents stay below this, so that a weight is one element of the order-31 group of 2.
const MAX_EXPONENT: u32 = 31;
const RANGE_BITS: usize = 16;

/// `value = sum 2^exponent * bit`, by increasing exponent.
type Expansion = Vec<(u32, u8)>;

/// Boolean wires that are only ever packed, replaced by one range-checked wire.
pub(crate) struct DigitAtom {
    pub(crate) wire: u32,
    /// Least significant first.
    pub(crate) digits: Vec<u32>,
    /// `2^(16 - width) * wire`, range-checked as well, when the atom is narrower than a limb.
    pub(crate) scaled: Option<u32>,
}

/// Derivations that justify removed rows in the lowered program's address space.
#[derive(Default)]
pub(crate) struct DigitCertificate {
    pub(crate) atoms: Vec<DigitAtom>,
    /// The value of every packed wire over digits and Boolean wires.
    pub(crate) expansions: Vec<(u32, Expansion)>,
    /// The rows that define a packed wire that is still read.
    pub(crate) steps: Vec<(u32, Row)>,
    pub(crate) removed: Vec<Row>,
}

/// A wire whose value is computed from other wires, not read from the assignment.
pub(crate) struct Composite {
    pub(crate) target: u32,
    pub(crate) terms: Vec<(u32, M31)>,
}

pub(super) struct Extracted {
    pub(super) rows: Vec<Row>,
    pub(super) certificate: DigitCertificate,
    pub(super) composites: Vec<Composite>,
    pub(super) ranges: Vec<u32>,
}

fn power(exponent: u32) -> M31 {
    (0..exponent).fold(one(), |value, _| value + value)
}

fn exponents() -> HashMap<u32, u32> {
    (0..MAX_EXPONENT)
        .map(|exponent| (power(exponent).0, exponent))
        .collect()
}

fn is_boolean(row: &Row) -> bool {
    row.m != zero()
        && row.wires[0] == row.wires[1]
        && row.wires[0] != NO_WIRE
        && row.wires[2] == NO_WIRE
        && row.l == zero() - row.m
        && row.r == zero()
        && row.o == zero()
        && row.k == zero()
}

fn is_plain_sum(row: &Row) -> bool {
    row.m == zero()
        && row.k == zero()
        && row.wires.iter().all(|&wire| wire != NO_WIRE)
        && row.wires[0] != row.wires[1]
        && row.wires[0] != row.wires[2]
        && row.wires[1] != row.wires[2]
}

fn merged(
    first: &[(u32, u8)],
    shift_first: u32,
    second: &[(u32, u8)],
    shift_second: u32,
) -> Option<Expansion> {
    let mut out = Vec::with_capacity(first.len() + second.len());
    let shifted = |terms: &[(u32, u8)], shift: u32| -> Option<Expansion> {
        terms
            .iter()
            .map(|&(bit, exponent)| {
                let exponent = u32::from(exponent) + shift;
                (exponent < MAX_EXPONENT).then_some((bit, exponent as u8))
            })
            .collect()
    };
    out.extend(shifted(first, shift_first)?);
    out.extend(shifted(second, shift_second)?);
    out.sort_unstable_by_key(|term| term.1);
    let disjoint_weights = out.windows(2).all(|pair| pair[0].1 != pair[1].1);
    let mut bits: Vec<u32> = out.iter().map(|term| term.0).collect();
    bits.sort_unstable();
    let disjoint_bits = bits.windows(2).all(|pair| pair[0] != pair[1]);
    (disjoint_weights && disjoint_bits).then_some(out)
}

/// The packed value of `row` if it is `wire = 2^i x + 2^j y` over two wires already expanded.
fn expansion_from(
    row: &Row,
    expansions: &[Option<Expansion>],
    exponents: &HashMap<u32, u32>,
) -> Option<(u32, Expansion)> {
    let terms = [
        (row.wires[0], row.l),
        (row.wires[1], row.r),
        (row.wires[2], row.o),
    ];
    let unknown: Vec<usize> = (0..3)
        .filter(|&slot| expansions[terms[slot].0 as usize].is_none())
        .collect();
    let &[target] = unknown.as_slice() else {
        return None;
    };
    let (wire, coefficient) = terms[target];
    if coefficient == zero() {
        return None;
    }
    let factor = zero() - coefficient.inverse();
    let (x, y) = (terms[(target + 1) % 3], terms[(target + 2) % 3]);
    let shift_of = |value: M31| exponents.get(&(value * factor).0).copied();
    let (shift_x, shift_y) = (shift_of(x.1)?, shift_of(y.1)?);
    let (first, second) = (
        expansions[x.0 as usize].as_ref()?,
        expansions[y.0 as usize].as_ref()?,
    );
    Some((wire, merged(first, shift_x, second, shift_y)?))
}

/// Replaces Boolean wires that only occur in binary packings by range-checked wires.
///
/// Any assignment of the new rows extends to the old ones: an atom in `[0, 2^k)` has binary digits,
/// and the packings stay the same field equations. The audit checks this on the result.
pub(super) fn extract(rows: Vec<Row>, wires: &mut Wires) -> Extracted {
    let exponents = exponents();
    let count = wires.count();
    let mut boolean = vec![false; count];
    let mut expansions: Vec<Option<Expansion>> = vec![None; count];
    for row in rows.iter().filter(|row| is_boolean(row)) {
        boolean[row.wires[0] as usize] = true;
        expansions[row.wires[0] as usize] = Some(vec![(row.wires[0], 0)]);
    }
    let mut consumed = vec![false; rows.len()];
    loop {
        let mut changed = false;
        for (index, row) in rows.iter().enumerate() {
            if consumed[index] || !is_plain_sum(row) {
                continue;
            }
            if let Some((wire, expansion)) = expansion_from(row, &expansions, &exponents) {
                expansions[wire as usize] = Some(expansion);
                consumed[index] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut external = vec![false; count];
    for (index, row) in rows.iter().enumerate() {
        if !consumed[index] && !is_boolean(row) {
            for &wire in row.wires.iter().filter(|&&wire| wire != NO_WIRE) {
                external[wire as usize] = true;
            }
        }
    }
    let is_free = |wires: &Wires, wire: usize| wires.pins[wire] == Pin::Free;
    let terminals: Vec<u32> = (0..count as u32)
        .filter(|&wire| {
            let index = wire as usize;
            expansions[index].is_some()
                && !boolean[index]
                && (external[index] || !is_free(wires, index))
        })
        .collect();

    let mut signature: Vec<Vec<(u32, u8)>> = vec![Vec::new(); count];
    for (position, &terminal) in terminals.iter().enumerate() {
        for &(bit, exponent) in expansions[terminal as usize]
            .as_ref()
            .expect("a terminal is expanded")
        {
            if !external[bit as usize] && is_free(wires, bit as usize) {
                signature[bit as usize].push((position as u32, exponent));
            }
        }
    }
    // A bit continues an atom when it follows the same bit one place higher in every packing.
    let mut next = vec![NO_WIRE; count];
    let mut has_previous = vec![false; count];
    for &terminal in &terminals {
        for pair in expansions[terminal as usize]
            .as_ref()
            .expect("a terminal is expanded")
            .windows(2)
        {
            let ((low, low_exponent), (high, high_exponent)) = (pair[0], pair[1]);
            if high_exponent != low_exponent + 1 {
                continue;
            }
            let (low_signature, high_signature) =
                (&signature[low as usize], &signature[high as usize]);
            let follows = !low_signature.is_empty()
                && low_signature.len() == high_signature.len()
                && low_signature
                    .iter()
                    .zip(high_signature)
                    .all(|(a, b)| a.0 == b.0 && u32::from(a.1) + 1 == u32::from(b.1));
            if follows {
                next[low as usize] = high;
                has_previous[high as usize] = true;
            }
        }
    }

    let mut atom_of = vec![NO_WIRE; count];
    let mut groups: Vec<Vec<u32>> = Vec::new();
    for bit in 0..count as u32 {
        if signature[bit as usize].is_empty() || has_previous[bit as usize] {
            continue;
        }
        let mut chain = vec![bit];
        while next[*chain.last().expect("a chain has a bit") as usize] != NO_WIRE {
            chain.push(next[*chain.last().expect("a chain has a bit") as usize]);
        }
        for digits in chain.chunks(RANGE_BITS).filter(|digits| digits.len() >= 2) {
            for &digit in digits {
                atom_of[digit as usize] = groups.len() as u32;
            }
            groups.push(digits.to_vec());
        }
    }

    // A packing that is exactly one atom gives the atom its wire.
    let mut atom_wire = vec![NO_WIRE; groups.len()];
    for &terminal in &terminals {
        let expansion = expansions[terminal as usize]
            .as_ref()
            .expect("a terminal is expanded");
        let atom = atom_of[expansion[0].0 as usize];
        let exact = atom != NO_WIRE
            && expansion[0].1 == 0
            && expansion.len() == groups[atom as usize].len()
            && expansion
                .iter()
                .all(|term| atom_of[term.0 as usize] == atom)
            && atom_wire[atom as usize] == NO_WIRE;
        if exact {
            atom_wire[atom as usize] = terminal;
        }
    }

    let mut ranges = Vec::new();
    let mut composites = Vec::new();
    let mut new_rows = Vec::new();
    let mut atoms = Vec::with_capacity(groups.len());
    for (group, digits) in groups.iter().enumerate() {
        if atom_wire[group] == NO_WIRE {
            let wire = wires.fresh(Origin::constant(zero()), Pin::Pure);
            atom_wire[group] = wire;
            let terms = digits
                .iter()
                .enumerate()
                .map(|(place, &digit)| (digit, power(place as u32)))
                .collect();
            composites.push(Composite {
                target: wire,
                terms,
            });
        }
        let wire = atom_wire[group];
        wires.pins[wire as usize] = wires.pins[wire as usize].max(Pin::Pure);
        ranges.push(wire);
        let scaled = (digits.len() < RANGE_BITS).then(|| {
            let scaled = wires.fresh(Origin::constant(zero()), Pin::Pure);
            let factor = power((RANGE_BITS - digits.len()) as u32);
            new_rows.push(Row {
                m: zero(),
                l: factor,
                r: zero() - one(),
                o: zero(),
                k: zero(),
                wires: [wire, scaled, NO_WIRE],
            });
            composites.push(Composite {
                target: scaled,
                terms: vec![(wire, factor)],
            });
            ranges.push(scaled);
            scaled
        });
        atoms.push(DigitAtom {
            wire,
            digits: digits.clone(),
            scaled,
        });
    }

    let mut steps = Vec::new();
    for &terminal in &terminals {
        let expansion = expansions[terminal as usize]
            .as_ref()
            .expect("a terminal is expanded");
        let mut parts: Vec<(u32, u32)> = Vec::new();
        let mut place = 0;
        while place < expansion.len() {
            let (bit, exponent) = expansion[place];
            let atom = atom_of[bit as usize];
            if atom == NO_WIRE {
                parts.push((bit, u32::from(exponent)));
                place += 1;
            } else {
                parts.push((atom_wire[atom as usize], u32::from(exponent)));
                place += groups[atom as usize].len();
            }
        }
        if let [(wire, exponent)] = parts[..] {
            if wire != terminal {
                let row = Row {
                    m: zero(),
                    l: power(exponent),
                    r: zero() - one(),
                    o: zero(),
                    k: zero(),
                    wires: [wire, terminal, NO_WIRE],
                };
                steps.push((terminal, row));
                new_rows.push(row);
            }
            continue;
        }
        let mut total = (parts[0].0, power(parts[0].1));
        for (position, &(wire, exponent)) in parts.iter().enumerate().skip(1) {
            let factor = power(exponent);
            let target = if position + 1 == parts.len() {
                terminal
            } else {
                wires.fresh(Origin::constant(zero()), Pin::Free)
            };
            let row = Row {
                m: zero(),
                l: total.1,
                r: factor,
                o: zero() - one(),
                k: zero(),
                wires: [total.0, wire, target],
            };
            steps.push((target, row));
            new_rows.push(row);
            if target != terminal {
                composites.push(Composite {
                    target,
                    terms: vec![(total.0, total.1), (wire, factor)],
                });
            }
            total = (target, one());
        }
    }

    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let dropped =
            consumed[index] || (is_boolean(&row) && atom_of[row.wires[0] as usize] != NO_WIRE);
        if dropped {
            removed.push(row);
        } else {
            kept.push(row);
        }
    }
    kept.extend(new_rows);
    let expansions = (0..count as u32)
        .filter(|&wire| !boolean[wire as usize])
        .filter_map(|wire| {
            expansions[wire as usize]
                .take()
                .map(|expansion| (wire, expansion))
        })
        .collect();
    let certificate = DigitCertificate {
        atoms,
        expansions,
        steps,
        removed,
    };
    Extracted {
        rows: kept,
        certificate,
        composites,
        ranges,
    }
}
