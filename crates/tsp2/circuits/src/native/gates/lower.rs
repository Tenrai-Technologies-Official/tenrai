use std::collections::{HashMap, HashSet};

use circuits::{
    circuit::Circuit,
    context::{FinalizedContext, U_VAR_IDX},
    ivalue::IValue,
};
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{
    Affine, GateProgram, MultisetRow, NO_WIRE, Origin, Row, XorRow,
    digits::extract,
    number::{Lowered, Settled, distinct, eliminate, finish},
    one,
    simplify::{Pin, Simplified, Wires},
    zero,
};
use crate::{native::keccak::NATIVE_KECCAK_KIND, native::sha512::NATIVE_SHA512_KIND};

const NO_GATE: u32 = u32::MAX;
const UNSET: Affine = Affine {
    wire: NO_WIRE,
    scale: one(),
    offset: zero(),
};
const NOTHING: Affine = Affine::constant(zero());

#[derive(Clone, Copy)]
enum Op {
    Add,
    Sub,
    Mul,
    Pointwise,
}

#[derive(Clone, Copy)]
struct Gate {
    op: Op,
    in0: u32,
    in1: u32,
    out: u32,
}

fn arithmetic_gates(circuit: &Circuit) -> Vec<Gate> {
    let mut gates = Vec::with_capacity(circuit.layout().first_permutation_row());
    gates.extend(circuit.add.iter().map(|g| Gate {
        op: Op::Add,
        in0: g.in0,
        in1: g.in1,
        out: g.out,
    }));
    gates.extend(circuit.sub.iter().map(|g| Gate {
        op: Op::Sub,
        in0: g.in0,
        in1: g.in1,
        out: g.out,
    }));
    gates.extend(circuit.mul.iter().map(|g| Gate {
        op: Op::Mul,
        in0: g.in0,
        in1: g.in1,
        out: g.out,
    }));
    gates.extend(circuit.pointwise_mul.iter().map(|g| Gate {
        op: Op::Pointwise,
        in0: g.in0 as u32,
        in1: g.in1 as u32,
        out: g.out as u32,
    }));
    gates
}

struct Pass<'a> {
    circuit: &'a Circuit,
    wires: Wires,
    forms: Vec<Affine>,
    wide: HashMap<u32, [Affine; 3]>,
    rows: Vec<Row>,
    constant_wires: HashMap<u32, u32>,
}

impl Pass<'_> {
    fn form(&self, var: u32) -> [Affine; 4] {
        let first = self.forms[var as usize];
        match self.wide.get(&var) {
            Some(rest) => [first, rest[0], rest[1], rest[2]],
            None => [first, NOTHING, NOTHING, NOTHING],
        }
    }

    fn set_form(&mut self, var: u32, form: [Affine; 4]) {
        self.forms[var as usize] = form[0];
        if form[1..] != [NOTHING; 3] {
            self.wide.insert(var, [form[1], form[2], form[3]]);
        }
    }

    fn fresh_of(&mut self, origin: Origin, pin: Pin) -> Affine {
        Affine::of(self.wires.fresh(origin, pin))
    }

    fn derived_origin(&self, form: &Affine) -> Origin {
        if form.is_constant() {
            return Origin::constant(form.offset);
        }
        self.wires.origins[form.wire as usize].through(form)
    }

    fn push_sum(&mut self, a: Affine, b: Affine, c: Affine) {
        self.rows.push(Row {
            m: zero(),
            l: a.scale,
            r: b.scale,
            o: zero() - c.scale,
            k: a.offset + b.offset - c.offset,
            wires: [a.wire, b.wire, c.wire],
        });
    }

    fn push_product(&mut self, a: Affine, b: Affine, c: Affine) {
        self.rows.push(Row {
            m: a.scale * b.scale,
            l: a.scale * b.offset,
            r: a.offset * b.scale,
            o: zero() - c.scale,
            k: a.offset * b.offset - c.offset,
            wires: [a.wire, b.wire, c.wire],
        });
    }

    fn constrain_equal(&mut self, left: Affine, right: Affine) {
        if left != right {
            self.push_sum(left, NOTHING, right);
        }
    }

    fn sum(&mut self, out: u32, coordinate: usize, a: Affine, b: Affine) -> Affine {
        a.plus(&b).unwrap_or_else(|| {
            let c = self.fresh_of(Origin::of(out, coordinate as u8), Pin::Free);
            self.push_sum(a, b, c);
            c
        })
    }

    fn product(&mut self, out: u32, coordinate: usize, a: Affine, b: Affine) -> Affine {
        if a.is_constant() {
            return b.times(a.offset);
        }
        if b.is_constant() {
            return a.times(b.offset);
        }
        let c = self.fresh_of(Origin::of(out, coordinate as u8), Pin::Free);
        self.push_product(a, b, c);
        c
    }

    /// The product with a QM31 constant, one linear form per output coordinate.
    fn scaled(
        &mut self,
        out: u32,
        form: [Affine; 4],
        constant: QM31,
    ) -> Result<[Affine; 4], String> {
        let units = [
            QM31::from_m31(one(), zero(), zero(), zero()),
            QM31::from_m31(zero(), one(), zero(), zero()),
            QM31::from_m31(zero(), zero(), one(), zero()),
            QM31::from_m31(zero(), zero(), zero(), one()),
        ];
        let columns = units.map(|unit| (constant * unit).to_m31_array());
        let mut output = [NOTHING; 4];
        for (coordinate, slot) in output.iter_mut().enumerate() {
            let mut total = NOTHING;
            let mut pending = None;
            for (input, column) in form.iter().zip(&columns) {
                let term = input.times(column[coordinate]);
                match total.plus(&term) {
                    Some(sum) => total = sum,
                    None if pending.is_none() => pending = Some(term),
                    None => return Err(format!("variable {out} mixes three wires")),
                }
            }
            *slot = match pending {
                Some(term) => self.sum(out, coordinate, total, term),
                None => total,
            };
        }
        Ok(output)
    }

    fn apply(&mut self, gate: &Gate) -> Result<[Affine; 4], String> {
        let (x, y) = (self.form(gate.in0), self.form(gate.in1));
        let out = gate.out;
        let value_of = |form: &[Affine; 4]| {
            form.iter().all(Affine::is_constant).then(|| {
                QM31::from_m31(
                    form[0].offset,
                    form[1].offset,
                    form[2].offset,
                    form[3].offset,
                )
            })
        };
        let scalar = |form: &[Affine; 4]| form[1..] == [NOTHING; 3];
        match gate.op {
            Op::Add => {
                let mut output = [NOTHING; 4];
                for j in 0..4 {
                    output[j] = self.sum(out, j, x[j], y[j]);
                }
                Ok(output)
            }
            Op::Sub => {
                let minus = zero() - one();
                let mut output = [NOTHING; 4];
                for j in 0..4 {
                    output[j] = self.sum(out, j, x[j], y[j].times(minus));
                }
                Ok(output)
            }
            Op::Pointwise => {
                let mut output = [NOTHING; 4];
                for j in 0..4 {
                    output[j] = self.product(out, j, x[j], y[j]);
                }
                Ok(output)
            }
            Op::Mul => {
                if let Some(constant) = value_of(&y) {
                    return self.scaled(out, x, constant);
                }
                if let Some(constant) = value_of(&x) {
                    return self.scaled(out, y, constant);
                }
                if scalar(&x) && scalar(&y) {
                    let first = self.product(out, 0, x[0], y[0]);
                    return Ok([first, NOTHING, NOTHING, NOTHING]);
                }
                Err(format!("variable {out} multiplies two non-scalar wires"))
            }
        }
    }

    fn define(&mut self, var: u32, gates: &[Gate], definer: &[u32]) -> Result<(), String> {
        let mut stack = vec![var];
        while let Some(&top) = stack.last() {
            if self.forms[top as usize] != UNSET {
                stack.pop();
                continue;
            }
            if stack.len() > self.forms.len() {
                return Err("the gates of the circuit form a cycle".to_owned());
            }
            let gate = gates[definer[top as usize] as usize];
            let mut ready = true;
            for input in [gate.in0, gate.in1] {
                if self.forms[input as usize] == UNSET {
                    stack.push(input);
                    ready = false;
                }
            }
            if ready {
                let form = self.apply(&gate)?;
                self.set_form(top, form);
                stack.pop();
            }
        }
        Ok(())
    }

    fn constant_wire(&mut self, value: M31) -> u32 {
        if let Some(&wire) = self.constant_wires.get(&value.0) {
            return wire;
        }
        let wire = self.wires.fresh(Origin::constant(value), Pin::Pure);
        self.push_sum(Affine::constant(value), NOTHING, Affine::of(wire));
        self.constant_wires.insert(value.0, wire);
        wire
    }

    /// A wire that holds exactly `form` at its own address.
    fn pure(&mut self, form: Affine) -> u32 {
        if form.is_constant() {
            return self.constant_wire(form.offset);
        }
        if form.is_wire() {
            let pin = &mut self.wires.pins[form.wire as usize];
            *pin = (*pin).max(Pin::Pure);
            return form.wire;
        }
        let origin = self.derived_origin(&form);
        let wire = self.wires.fresh(origin, Pin::Pure);
        self.push_sum(form, NOTHING, Affine::of(wire));
        wire
    }

    /// A wire of its own with the value of `form`.
    fn fixed(&mut self, form: Affine) -> u32 {
        let origin = self.derived_origin(&form);
        let wire = self.wires.fresh(origin, Pin::Fixed);
        self.push_sum(form, NOTHING, Affine::of(wire));
        wire
    }

    fn scalar_of(&self, var: u32) -> Result<Affine, String> {
        let form = self.form(var);
        if form[1..] != [NOTHING; 3] {
            return Err(format!("variable {var} must be scalar here"));
        }
        Ok(form[0])
    }

    fn pure_limb(&mut self, form: Affine) -> u32 {
        if form == NOTHING {
            NO_WIRE
        } else {
            self.pure(form)
        }
    }

    /// Rewrites all rows until every remaining row is a real constraint.
    fn settle(&mut self) -> Result<(), String> {
        loop {
            let mut changed = false;
            let mut kept = Vec::with_capacity(self.rows.len());
            for row in std::mem::take(&mut self.rows) {
                match self.wires.simplify(&row) {
                    Simplified::Trivial => changed = true,
                    Simplified::Contradiction => {
                        return Err("the circuit can never be satisfied".to_owned());
                    }
                    Simplified::Solved { wire, value } => {
                        if self.wires.solve(wire, value) {
                            changed = true;
                        } else {
                            kept.push(one_wire_row(wire, value));
                        }
                    }
                    Simplified::Alias {
                        left,
                        scale,
                        offset,
                        right,
                    } => {
                        if self.wires.link(left, scale, offset, right) {
                            changed = true;
                        } else {
                            kept.push(two_wire_row(left, scale, offset, right));
                        }
                    }
                    Simplified::Kept(row) => kept.push(row),
                }
            }
            self.rows = kept;
            if !changed {
                return Ok(());
            }
        }
    }
}

fn one_wire_row(wire: u32, value: M31) -> Row {
    let none = NO_WIRE;
    Row {
        m: zero(),
        l: one(),
        r: zero(),
        o: zero(),
        k: zero() - value,
        wires: [wire, none, none],
    }
}

fn two_wire_row(left: u32, scale: M31, offset: M31, right: u32) -> Row {
    let (r, k) = (zero() - scale, zero() - offset);
    Row {
        m: zero(),
        l: one(),
        r,
        o: zero(),
        k,
        wires: [left, right, NO_WIRE],
    }
}

fn special_gates(pass: &mut Pass<'_>) -> Result<Lowered, String> {
    let circuit = pass.circuit;
    if !circuit.blake_g_gate.is_empty() {
        return Err("the scalar relation has no blake gate".to_owned());
    }
    let mut ranges = Vec::with_capacity(circuit.m31_to_u32.len());
    for gate in &circuit.m31_to_u32 {
        if gate.input != gate.out {
            return Err("only 16-bit self checks lower to a range check".to_owned());
        }
        let form = pass.scalar_of(gate.input as u32)?;
        ranges.push(pass.pure(form));
    }
    let mut xors = Vec::with_capacity(2 * circuit.triple_xor.len());
    for gate in &circuit.triple_xor {
        let inputs = [gate.input_a, gate.input_b, gate.input_c].map(|var| pass.form(var as u32));
        let out = pass.form(gate.out as u32);
        for limb in 0..2 {
            let first = pass.pure(inputs[0][limb]);
            let second = pass.pure(inputs[1][limb]);
            let inputs = [first, second, pass.pure_limb(inputs[2][limb])];
            let out = pass.pure(out[limb]);
            xors.push(XorRow { inputs, out });
        }
    }
    let mut multisets = Vec::with_capacity(circuit.permutation.len());
    for gate in &circuit.permutation {
        let mut wires_of = |vars: &[usize]| -> Result<Vec<u32>, String> {
            vars.iter()
                .map(|&var| {
                    let form = pass.scalar_of(var as u32)?;
                    Ok(pass.pure(form))
                })
                .collect()
        };
        let inputs = wires_of(&gate.inputs)?;
        let outputs = wires_of(&gate.outputs)?;
        multisets.push(MultisetRow { inputs, outputs });
    }
    let (mut sha, mut keccak) = (Vec::new(), Vec::new());
    for gate in &circuit.native {
        let mut wires = Vec::with_capacity(gate.vars.len());
        for &var in &gate.vars {
            let form = pass.scalar_of(var as u32)?;
            wires.push(match gate.kind {
                NATIVE_SHA512_KIND => pass.pure(form),
                NATIVE_KECCAK_KIND => pass.fixed(form),
                kind => return Err(format!("unknown native gate {kind}")),
            });
        }
        if gate.kind == NATIVE_SHA512_KIND {
            sha.push(wires)
        } else {
            keccak.push(wires)
        }
    }
    let mut public = Vec::with_capacity(circuit.output.len());
    for gate in circuit.output.iter().filter(|gate| gate.in0 != U_VAR_IDX) {
        let form = pass.form(gate.in0 as u32);
        public.push(form.map(|coordinate| {
            if coordinate.is_constant() {
                coordinate
            } else {
                Affine::of(pass.pure(coordinate))
            }
        }));
    }
    Ok(Lowered {
        ranges,
        xors,
        multisets,
        sha,
        keccak,
        public,
    })
}

fn seed_forms<Value: IValue>(
    pass: &mut Pass<'_>,
    context: &FinalizedContext<Value>,
    gates: &[Gate],
) -> Vec<u32> {
    let circuit = pass.circuit;
    for (value, var) in context.context.constants() {
        pass.set_form(var.idx as u32, value.to_m31_array().map(Affine::constant));
    }
    let mut definer = vec![NO_GATE; circuit.n_vars];
    for (index, gate) in gates.iter().enumerate() {
        let out = gate.out as usize;
        if gate.out != gate.in0
            && gate.out != gate.in1
            && pass.forms[out] == UNSET
            && definer[out] == NO_GATE
        {
            definer[out] = index as u32;
        }
    }
    for gate in &circuit.triple_xor {
        let low = pass.fresh_of(Origin::of(gate.out as u32, 0), Pin::Pure);
        let high = pass.fresh_of(Origin::of(gate.out as u32, 1), Pin::Pure);
        pass.set_form(gate.out as u32, [low, high, NOTHING, NOTHING]);
        definer[gate.out] = NO_GATE;
    }
    let outputs: HashSet<usize> = circuit.output.iter().map(|gate| gate.in0).collect();
    let mut scalar: HashSet<usize> = circuit
        .native
        .iter()
        .flat_map(|gate| gate.vars.clone())
        .collect();
    scalar.extend(
        circuit
            .permutation
            .iter()
            .flat_map(|gate| gate.outputs.iter().copied()),
    );
    scalar.extend(circuit.m31_to_u32.iter().map(|gate| gate.input));
    for gate in gates {
        let source = gate.in0 as usize;
        let copy = matches!(gate.op, Op::Add) && gate.in1 as usize == context.context.zero().idx;
        if copy
            && outputs.contains(&(gate.out as usize))
            && pass.forms[source] == UNSET
            && definer[source] == NO_GATE
            && !scalar.contains(&source)
        {
            let form = [0, 1, 2, 3].map(|j| pass.fresh_of(Origin::of(gate.in0, j), Pin::Free));
            pass.set_form(gate.in0, form);
        }
    }
    for (var, gate) in definer.iter().enumerate().take(circuit.n_vars) {
        if pass.forms[var] == UNSET && *gate == NO_GATE {
            pass.forms[var] = pass.fresh_of(Origin::of(var as u32, 0), Pin::Free);
        }
    }
    definer
}

/// Lowers a finalized circuit to scalar rows. The topology alone decides the
/// result, so an assignment and a verifier without values get the same program.
pub(crate) fn lower<Value: IValue>(
    context: &FinalizedContext<Value>,
) -> Result<GateProgram, String> {
    let circuit = context.circuit();
    let mut pass = Pass {
        circuit,
        wires: Wires::new(),
        forms: vec![UNSET; circuit.n_vars],
        wide: HashMap::new(),
        rows: Vec::new(),
        constant_wires: HashMap::new(),
    };
    let gates = arithmetic_gates(circuit);
    let definer = seed_forms(&mut pass, context, &gates);
    for var in 0..circuit.n_vars as u32 {
        pass.define(var, &gates, &definer)?;
    }
    for (index, gate) in gates.iter().enumerate() {
        if definer[gate.out as usize] != index as u32 {
            let computed = pass.apply(gate)?;
            let current = pass.form(gate.out);
            for (left, right) in current.into_iter().zip(computed) {
                pass.constrain_equal(left, right);
            }
        }
    }
    for gate in &circuit.eq {
        let (left, right) = (pass.form(gate.in0), pass.form(gate.in1));
        for (left, right) in left.into_iter().zip(right) {
            pass.constrain_equal(left, right);
        }
    }
    let mut lowered = special_gates(&mut pass)?;
    pass.settle()?;
    let rows = distinct(std::mem::take(&mut pass.rows));
    let extracted = extract(rows, &mut pass.wires);
    lowered.ranges.extend(extracted.ranges);
    let (rows, definitions) = eliminate(extracted.rows, &pass.wires);
    let Pass {
        wires, forms, wide, ..
    } = pass;
    let digits = (extracted.certificate, extracted.composites);
    finish(
        Settled {
            wires,
            forms,
            wide,
            rows,
            definitions,
            digits,
        },
        lowered,
    )
}
