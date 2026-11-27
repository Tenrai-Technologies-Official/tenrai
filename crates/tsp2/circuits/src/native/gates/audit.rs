use std::collections::{HashMap, HashSet};

use circuits::{
    context::{FinalizedContext, U_VAR_IDX},
    ivalue::IValue,
};
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{Affine, GateProgram, NO_WIRE, Row, one, zero};
use crate::native::keccak::{LANES, NATIVE_KECCAK_KIND};
use crate::native::sha512::NATIVE_SHA512_KIND;

/// Counts checked obligations by kind.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AuditReport {
    pub(crate) obligations: u64,
    pub(crate) identities: u64,
    pub(crate) rows: u64,
    pub(crate) definitions: u64,
    pub(crate) digits: u64,
}

const MAX_TERMS: usize = 5;

/// A polynomial of degree at most two over addresses, normalized to leading
/// coefficient one, so that scalar multiples of a relation compare equal.
type Key = [u32; 3 * MAX_TERMS];

#[derive(Default)]
struct Polynomial {
    terms: Vec<(u32, u32, M31)>,
}

impl Polynomial {
    fn add_term(&mut self, first: u32, second: u32, coefficient: M31) {
        if coefficient != zero() {
            self.terms
                .push((first.min(second), first.max(second), coefficient));
        }
    }

    fn add_affine(&mut self, form: &Affine, factor: M31) {
        if !form.is_constant() {
            self.add_term(form.wire, NO_WIRE, form.scale * factor);
        }
        self.add_term(NO_WIRE, NO_WIRE, form.offset * factor);
    }

    fn add_product(&mut self, a: &Affine, b: &Affine, factor: M31) {
        if !a.is_constant() && !b.is_constant() {
            self.add_term(a.wire, b.wire, a.scale * b.scale * factor);
        }
        if !a.is_constant() {
            self.add_term(a.wire, NO_WIRE, a.scale * b.offset * factor);
        }
        if !b.is_constant() {
            self.add_term(b.wire, NO_WIRE, a.offset * b.scale * factor);
        }
        self.add_term(NO_WIRE, NO_WIRE, a.offset * b.offset * factor);
    }

    fn of_row(row: &Row) -> Self {
        let mut polynomial = Self::default();
        let [a, b, c] = row.wires;
        if a != NO_WIRE && b != NO_WIRE {
            polynomial.add_term(a, b, row.m);
        }
        if a != NO_WIRE {
            polynomial.add_term(a, NO_WIRE, row.l);
        }
        if b != NO_WIRE {
            polynomial.add_term(b, NO_WIRE, row.r);
        }
        if c != NO_WIRE {
            polynomial.add_term(c, NO_WIRE, row.o);
        }
        polynomial.add_term(NO_WIRE, NO_WIRE, row.k);
        polynomial
    }

    /// `None` when the polynomial is identically zero.
    fn key(mut self) -> Result<Option<Key>, String> {
        self.terms.sort_unstable_by_key(|term| (term.0, term.1));
        let mut merged: Vec<(u32, u32, M31)> = Vec::with_capacity(self.terms.len());
        for term in self.terms {
            match merged.last_mut() {
                Some(last) if (last.0, last.1) == (term.0, term.1) => last.2 += term.2,
                _ => merged.push(term),
            }
        }
        merged.retain(|term| term.2 != zero());
        if merged.is_empty() {
            return Ok(None);
        }
        if merged.len() > MAX_TERMS {
            return Err("a relation has more terms than any row".to_owned());
        }
        let inverse = merged[0].2.inverse();
        let mut key = [0_u32; 3 * MAX_TERMS];
        for (slot, term) in key.chunks_exact_mut(3).zip(&merged) {
            slot.copy_from_slice(&[term.0, term.1, (term.2 * inverse).0]);
        }
        Ok(Some(key))
    }
}

struct Audit<'a> {
    program: &'a GateProgram,
    rows: HashSet<Key>,
    definitions: HashSet<Key>,
    /// Removed rows that any assignment of the program satisfies once it has its digits.
    implied: HashSet<Key>,
    report: AuditReport,
}

impl Audit<'_> {
    fn require(&mut self, polynomial: Polynomial, what: &str) -> Result<(), String> {
        self.report.obligations += 1;
        match polynomial.key()? {
            None => self.report.identities += 1,
            Some(key) if self.rows.contains(&key) => self.report.rows += 1,
            Some(key) if self.definitions.contains(&key) => self.report.definitions += 1,
            Some(key) if self.implied.contains(&key) => self.report.digits += 1,
            Some(_) => return Err(format!("{what} does not follow from the program")),
        }
        Ok(())
    }

    fn require_equal(&mut self, left: &Affine, right: &Affine, what: &str) -> Result<(), String> {
        let mut polynomial = Polynomial::default();
        polynomial.add_affine(left, one());
        polynomial.add_affine(right, zero() - one());
        self.require(polynomial, what)
    }

    fn require_scalar(&mut self, var: u32, what: &str) -> Result<(), String> {
        let form = self.program.form(var);
        for coordinate in &form[1..] {
            self.require_equal(coordinate, &Affine::constant(zero()), what)?;
        }
        Ok(())
    }

    fn sum(&mut self, in0: u32, in1: u32, out: u32, sign: M31) -> Result<(), String> {
        let (x, y, z) = (
            self.program.form(in0),
            self.program.form(in1),
            self.program.form(out),
        );
        for j in 0..4 {
            let mut polynomial = Polynomial::default();
            polynomial.add_affine(&z[j], one());
            polynomial.add_affine(&x[j], zero() - one());
            polynomial.add_affine(&y[j], zero() - sign);
            self.require(polynomial, "a sum gate")?;
        }
        Ok(())
    }

    fn pointwise(&mut self, in0: u32, in1: u32, out: u32) -> Result<(), String> {
        let (x, y, z) = (
            self.program.form(in0),
            self.program.form(in1),
            self.program.form(out),
        );
        for j in 0..4 {
            let mut polynomial = Polynomial::default();
            polynomial.add_affine(&z[j], one());
            polynomial.add_product(&x[j], &y[j], zero() - one());
            self.require(polynomial, "a pointwise gate")?;
        }
        Ok(())
    }

    fn product(&mut self, table: &Table, in0: u32, in1: u32, out: u32) -> Result<(), String> {
        let (x, y, z) = (
            self.program.form(in0),
            self.program.form(in1),
            self.program.form(out),
        );
        for j in 0..4 {
            let mut polynomial = Polynomial::default();
            polynomial.add_affine(&z[j], one());
            for c in 0..4 {
                for d in 0..4 {
                    polynomial.add_product(&x[c], &y[d], zero() - table[c][d][j]);
                }
            }
            self.require(polynomial, "a product gate")?;
        }
        Ok(())
    }

    fn check_definitions(&mut self) -> Result<(), String> {
        let n_live = self.program.n_live;
        let mut defined = HashSet::new();
        for (wire, row) in self.program.definitions.iter().rev() {
            if *wire < n_live || !defined.insert(*wire) {
                return Err("a definition must introduce a dead wire once".to_owned());
            }
            let coefficient = row
                .wires
                .iter()
                .zip([row.l, row.r, row.o])
                .filter(|(slot, _)| *slot == wire)
                .map(|(_, value)| value)
                .fold(zero(), |sum, value| sum + value);
            let in_product = row.m != zero() && (row.wires[0] == *wire || row.wires[1] == *wire);
            if coefficient == zero() || in_product {
                return Err("a definition must be linear in its wire".to_owned());
            }
            for &other in row
                .wires
                .iter()
                .filter(|&&other| other != NO_WIRE && other != *wire)
            {
                if other >= n_live && !defined.contains(&other) {
                    return Err("a definition reads a wire before its definition".to_owned());
                }
            }
        }
        Ok(())
    }
}

/// A linear form over digits and Boolean wires, sorted by wire.
type BitForm = Vec<(u32, M31)>;

fn combine(
    left: &[(u32, M31)],
    left_factor: M31,
    right: &[(u32, M31)],
    right_factor: M31,
) -> BitForm {
    let mut terms: Vec<(u32, M31)> = left
        .iter()
        .map(|&(bit, value)| (bit, value * left_factor))
        .chain(
            right
                .iter()
                .map(|&(bit, value)| (bit, value * right_factor)),
        )
        .collect();
    terms.sort_unstable_by_key(|term| term.0);
    let mut out: BitForm = Vec::with_capacity(terms.len());
    for (bit, value) in terms {
        match out.last_mut() {
            Some(last) if last.0 == bit => last.1 += value,
            _ => out.push((bit, value)),
        }
    }
    out.retain(|term| term.1 != zero());
    out
}

fn is_boolean_row(row: &Row) -> bool {
    row.m != zero()
        && row.wires[0] == row.wires[1]
        && row.wires[0] != NO_WIRE
        && row.wires[2] == NO_WIRE
        && row.l == zero() - row.m
        && row.r == zero()
        && row.o == zero()
        && row.k == zero()
}

/// Shows that the rows a lowering removed hold for any assignment of the rows that stayed. An atom
/// is range-checked to its width, so it has binary digits; the packed wires are the sums of those
/// digits, by definition if they are dead and by the rows that stayed if they are live.
fn check_digits(audit: &mut Audit<'_>) -> Result<(), String> {
    let program = audit.program;
    let certificate = &program.digits;
    let n_live = program.n_live;
    let ranges: HashSet<u32> = program.ranges.iter().copied().collect();
    let mut value: HashMap<u32, BitForm> = HashMap::new();
    let mut digits = HashSet::new();
    for atom in &certificate.atoms {
        let width = atom.digits.len();
        if !(2..=16).contains(&width) || atom.wire >= n_live || !ranges.contains(&atom.wire) {
            return Err("an atom must be a live range-checked wire of 2 to 16 bits".to_owned());
        }
        match atom.scaled {
            None if width == 16 => {}
            Some(scaled) if width < 16 && ranges.contains(&scaled) => {
                let factor = M31::from(1_u32 << (16 - width));
                let mut polynomial = Polynomial::default();
                polynomial.add_term(atom.wire, NO_WIRE, factor);
                polynomial.add_term(scaled, NO_WIRE, zero() - one());
                let key = polynomial.key()?.ok_or("a scaled atom is its own atom")?;
                if !audit.rows.contains(&key) {
                    return Err("the scaled wire of an atom has no row".to_owned());
                }
            }
            _ => return Err("an atom below 16 bits needs its scaled range check".to_owned()),
        }
        let mut form = Vec::with_capacity(width);
        let mut weight = one();
        for &digit in &atom.digits {
            if digit < n_live || !digits.insert(digit) {
                return Err("a digit must be a dead wire of one atom".to_owned());
            }
            form.push((digit, weight));
            weight = weight + weight;
        }
        form.sort_unstable_by_key(|term| term.0);
        if value.insert(atom.wire, form).is_some() {
            return Err("two atoms share a wire".to_owned());
        }
    }
    let booleans: HashSet<u32> = program
        .rows
        .iter()
        .filter(|row| is_boolean_row(row))
        .map(|row| row.wires[0])
        .collect();
    let bit_form = |wire: u32| -> Option<BitForm> {
        (digits.contains(&wire) || booleans.contains(&wire)).then(|| vec![(wire, one())])
    };
    let form_of = |value: &HashMap<u32, BitForm>, wire: u32| -> Result<BitForm, String> {
        if wire == NO_WIRE {
            return Ok(Vec::new());
        }
        value
            .get(&wire)
            .cloned()
            .or_else(|| bit_form(wire))
            .ok_or_else(|| format!("wire {wire} has no value"))
    };
    for (target, row) in &certificate.steps {
        let key = Polynomial::of_row(row).key()?.ok_or("a step is empty")?;
        if !audit.rows.contains(&key) && !audit.definitions.contains(&key) {
            return Err("a packing step is no row of the program".to_owned());
        }
        if row.m != zero() || row.k != zero() || row.o == zero() && row.r == zero() {
            return Err("a packing step must be linear".to_owned());
        }
        let (own, others): (Vec<_>, Vec<_>) = [
            (row.wires[0], row.l),
            (row.wires[1], row.r),
            (row.wires[2], row.o),
        ]
        .into_iter()
        .filter(|term| term.0 != NO_WIRE)
        .partition(|term| term.0 == *target);
        let [(_, coefficient)] = own[..] else {
            return Err("a packing step must define its wire once".to_owned());
        };
        let factor = zero() - coefficient.inverse();
        let mut total = Vec::new();
        for (wire, weight) in others {
            total = combine(&total, one(), &form_of(&value, wire)?, weight * factor);
        }
        if value.get(target).is_some_and(|previous| *previous != total) {
            return Err("a packing step gives its wire another value".to_owned());
        }
        value.insert(*target, total);
    }
    for (wire, terms) in &certificate.expansions {
        let mut claimed = Vec::with_capacity(terms.len());
        for &(bit, exponent) in terms {
            if bit_form(bit).is_none() || exponent >= 31 {
                return Err("an expansion must be over digits and Boolean wires".to_owned());
            }
            claimed.push((bit, M31::from(1_u32 << exponent)));
        }
        claimed.sort_unstable_by_key(|term| term.0);
        match value.get(wire) {
            Some(shown) if *shown != claimed => {
                return Err("a packed wire has another value in the rows".to_owned());
            }
            Some(_) => {}
            None if *wire < n_live => return Err("a live packed wire has no row".to_owned()),
            None => {
                value.insert(*wire, claimed);
            }
        }
    }
    for row in &certificate.removed {
        if is_boolean_row(row) {
            if !digits.contains(&row.wires[0]) {
                return Err("only the Boolean row of a digit may go".to_owned());
            }
        } else {
            if row.m != zero() || row.k != zero() {
                return Err("only a plain packing may go".to_owned());
            }
            let mut total = Vec::new();
            for (wire, weight) in [
                (row.wires[0], row.l),
                (row.wires[1], row.r),
                (row.wires[2], row.o),
            ] {
                total = combine(&total, one(), &form_of(&value, wire)?, weight);
            }
            if !total.is_empty() {
                return Err("a removed packing does not follow from its digits".to_owned());
            }
        }
        if let Some(key) = Polynomial::of_row(row).key()? {
            audit.implied.insert(key);
        }
    }
    Ok(())
}

type Table = [[[M31; 4]; 4]; 4];

fn structure_constants() -> Table {
    let units = [
        QM31::from_m31(one(), zero(), zero(), zero()),
        QM31::from_m31(zero(), one(), zero(), zero()),
        QM31::from_m31(zero(), zero(), one(), zero()),
        QM31::from_m31(zero(), zero(), zero(), one()),
    ];
    units.map(|left| units.map(|right| (left * right).to_m31_array()))
}

/// Shows that every gate of the circuit follows from the program, without using
/// anything of the lowering but its result. For any address assignment that
/// satisfies the rows and the components, the forms give a satisfying
/// assignment of the circuit.
pub(crate) fn audit<Value: IValue>(
    context: &FinalizedContext<Value>,
    program: &GateProgram,
) -> Result<AuditReport, String> {
    let circuit = context.circuit();
    if !circuit.blake_g_gate.is_empty() {
        return Err("the program has no blake gate".to_owned());
    }
    if program.forms.len() != circuit.n_vars {
        return Err("the program covers another circuit".to_owned());
    }
    let keys = |rows: &mut dyn Iterator<Item = &Row>| -> Result<HashSet<Key>, String> {
        rows.filter_map(|row| Polynomial::of_row(row).key().transpose())
            .collect()
    };
    let live = |wire: u32| wire == NO_WIRE || wire < program.n_live;
    if !program
        .rows
        .iter()
        .all(|row| row.wires.iter().all(|&wire| live(wire)))
    {
        return Err("a row reads a dead wire".to_owned());
    }
    let rows = keys(&mut program.rows.iter())?;
    let definitions = keys(&mut program.definitions.iter().map(|(_, row)| row))?;
    let mut audit = Audit {
        program,
        rows,
        definitions,
        implied: HashSet::new(),
        report: AuditReport::default(),
    };
    audit.check_definitions()?;
    check_digits(&mut audit)?;

    for (value, var) in context.context.constants() {
        let form = program.form(var.idx as u32);
        for (coordinate, value) in form.iter().zip(value.to_m31_array()) {
            if *coordinate != Affine::constant(value) {
                return Err(format!("constant {value} has another form"));
            }
        }
    }
    let minus = zero() - one();
    for gate in &circuit.add {
        audit.sum(gate.in0, gate.in1, gate.out, one())?;
    }
    for gate in &circuit.sub {
        audit.sum(gate.in0, gate.in1, gate.out, minus)?;
    }
    let table = structure_constants();
    for gate in &circuit.mul {
        audit.product(&table, gate.in0, gate.in1, gate.out)?;
    }
    for gate in &circuit.pointwise_mul {
        audit.pointwise(gate.in0 as u32, gate.in1 as u32, gate.out as u32)?;
    }
    for gate in &circuit.eq {
        let (left, right) = (program.form(gate.in0), program.form(gate.in1));
        for j in 0..4 {
            audit.require_equal(&left[j], &right[j], "an equality gate")?;
        }
    }
    check_special_gates(&mut audit, circuit)?;
    Ok(audit.report)
}

fn check_special_gates(
    audit: &mut Audit<'_>,
    circuit: &circuits::circuit::Circuit,
) -> Result<(), String> {
    let program = audit.program;
    let atom_ranges: usize = program
        .digits
        .atoms
        .iter()
        .map(|atom| 1 + usize::from(atom.scaled.is_some()))
        .sum();
    if program.ranges.len() != circuit.m31_to_u32.len() + atom_ranges
        || program.xors.len() != 2 * circuit.triple_xor.len()
        || program.multisets.len() != circuit.permutation.len()
    {
        return Err("the program has another number of special gates".to_owned());
    }
    for (gate, &wire) in circuit.m31_to_u32.iter().zip(&program.ranges) {
        if gate.input != gate.out {
            return Err("only 16-bit self checks lower to a range check".to_owned());
        }
        let var = gate.input as u32;
        audit.require_equal(&Affine::of(wire), &program.form(var)[0], "a range check")?;
        audit.require_scalar(var, "a range check")?;
    }
    for (gate, rows) in circuit.triple_xor.iter().zip(program.xors.chunks_exact(2)) {
        let vars = [gate.input_a, gate.input_b, gate.input_c, gate.out].map(|var| var as u32);
        let forms = vars.map(|var| program.form(var));
        for form in &forms {
            for coordinate in &form[2..] {
                audit.require_equal(coordinate, &Affine::constant(zero()), "a xor word")?;
            }
        }
        for (limb, row) in rows.iter().enumerate() {
            for (index, &wire) in row.inputs.iter().enumerate() {
                let slot = if wire == NO_WIRE {
                    Affine::constant(zero())
                } else {
                    Affine::of(wire)
                };
                audit.require_equal(&slot, &forms[index][limb], "a xor input")?;
            }
            audit.require_equal(&Affine::of(row.out), &forms[3][limb], "a xor output")?;
        }
    }
    for (gate, row) in circuit.permutation.iter().zip(&program.multisets) {
        if gate.inputs.len() != row.inputs.len() || gate.outputs.len() != row.outputs.len() {
            return Err("a permutation changed its size".to_owned());
        }
        let pairs = gate
            .inputs
            .iter()
            .zip(&row.inputs)
            .chain(gate.outputs.iter().zip(&row.outputs));
        for (&var, &wire) in pairs {
            audit.require_equal(
                &Affine::of(wire),
                &program.form(var as u32)[0],
                "a permutation wire",
            )?;
            audit.require_scalar(var as u32, "a permutation wire")?;
        }
    }
    check_native_gates(audit, circuit)?;
    let outputs = circuit.output.iter().filter(|gate| gate.in0 != U_VAR_IDX);
    if outputs.clone().count() != program.public.len() {
        return Err("the program has another public output count".to_owned());
    }
    for (gate, public) in outputs.zip(&program.public) {
        let form = program.form(gate.in0 as u32);
        for j in 0..4 {
            audit.require_equal(&public[j], &form[j], "a public output")?;
        }
    }
    Ok(())
}

fn check_native_gates(
    audit: &mut Audit<'_>,
    circuit: &circuits::circuit::Circuit,
) -> Result<(), String> {
    let program = audit.program;
    let (mut sha_calls, mut keccak_calls) = (program.sha.iter(), program.keccak.iter());
    let limb = |audit: &mut Audit<'_>, var: usize, address: u32| -> Result<(), String> {
        audit.require_equal(
            &Affine::of(address),
            &program.form(var as u32)[0],
            "a native limb",
        )?;
        audit.require_scalar(var as u32, "a native limb")
    };
    for gate in &circuit.native {
        match gate.kind {
            NATIVE_SHA512_KIND => {
                let call = sha_calls.next().ok_or("a SHA-512 call is missing")?;
                let addresses = call
                    .state_in
                    .iter()
                    .chain(&call.block)
                    .chain(&call.state_out)
                    .flatten();
                for (&var, &address) in gate.vars.iter().zip(addresses) {
                    limb(audit, var, address)?;
                }
            }
            NATIVE_KECCAK_KIND => {
                let call = keccak_calls.next().ok_or("a Keccak call is missing")?;
                for (index, &var) in gate.vars.iter().enumerate() {
                    let (base, shift) = if index < 4 * LANES {
                        (call.input_base, index)
                    } else {
                        (call.output_base, index - 4 * LANES)
                    };
                    limb(audit, var, base + shift as u32)?;
                }
            }
            kind => return Err(format!("unknown native gate {kind}")),
        }
    }
    if sha_calls.next().is_some() || keccak_calls.next().is_some() {
        return Err("the program has a native call the circuit does not".to_owned());
    }
    Ok(())
}
