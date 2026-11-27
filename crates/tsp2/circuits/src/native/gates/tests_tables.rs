use circuit_common::N_RESERVED;
use circuits::{
    blake::triple_xor,
    context::{Context, FinalizedContext},
    ivalue::{IValue, NoValue},
    ops::{Guess, add, guess},
    wrappers::{U16Wrapper, U32Wrapper},
};
use stwo::core::{
    fields::{m31::M31, qm31::QM31},
    fri::FriConfig,
};

use super::{
    GateProgram, GateProverInputs, GateStatement,
    check::component_violations,
    claims::{TABLE_CLAIM_ENTRY, claim_entries},
    encoding::{VerifierKey, encode_proof},
    layout::{TABLE_ENTRIES, TABLE_RESERVED_ENTRY},
    lower, prove_gates, q1_profile,
    release::verify_private_transfer,
    statement::BaseColumns,
    verify_gates,
};
use crate::{native::blinding::Blinding, native::sha512::trace_storage_index};

fn quick_fri() -> FriConfig {
    FriConfig::new(8, 0, 2, 20, 4)
}

fn ranged<Value: IValue>(value: u32) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let x = *U16Wrapper::new_unsafe(Value::from_qm31(QM31::from(value)))
        .guess(&mut context)
        .raw();
    let zero = context.zero();
    let mut outputs = [zero; N_RESERVED];
    outputs[0] = x;
    context.set_outputs(&outputs);
    context.finalize(false)
}

fn xored<Value: IValue>(a: u32, b: u32) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let limbs = |context: &mut Context<Value>, value: u32| {
        let low = guess(context, Value::from_qm31(QM31::from(value & 0xffff)));
        let high = guess(context, Value::from_qm31(QM31::from(value >> 16)));
        let imaginary = context.constant(QM31::from_m31(
            M31::from(0_u32),
            M31::from(1_u32),
            M31::from(0_u32),
            M31::from(0_u32),
        ));
        let shifted = circuits::ops::mul(context, high, imaginary);
        U32Wrapper::new_unsafe(add(context, low, shifted))
    };
    let left = limbs(&mut context, a);
    let right = limbs(&mut context, b);
    let none = U32Wrapper::new_unsafe(context.zero());
    let out = triple_xor(&mut context, left, right, none);
    let zero = context.zero();
    let mut outputs = [zero; N_RESERVED];
    outputs[0] = *out.raw();
    context.set_outputs(&outputs);
    context.finalize(false)
}

fn public_of(program: &GateProgram, wires: &[M31]) -> Vec<QM31> {
    program
        .public
        .iter()
        .map(|form| {
            QM31::from_m31_array(
                form.map(|coordinate| coordinate.eval(|wire| wires[wire as usize])),
            )
        })
        .collect()
}

fn values_of(context: &FinalizedContext<QM31>) -> Vec<QM31> {
    let values = context.values();
    (0..values.len()).map(|index| values[index]).collect()
}

fn prove_and_verify(
    witnessed: &GateProgram,
    verifier: &GateProgram,
    wires: &[M31],
    tamper: &dyn Fn(&mut BaseColumns),
) -> Result<(), String> {
    let statement = GateStatement::new(witnessed).expect("the program lays out");
    let public = public_of(witnessed, wires);
    let inputs = GateProverInputs {
        wires,
        public: &public,
        blinding_seed: [3; 32],
        tamper: Some(tamper),
        unchecked: true,
    };
    let proof =
        prove_gates(&statement, inputs, quick_fri()).map_err(|error| format!("prover: {error}"))?;
    let statement = GateStatement::new(verifier).expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(quick_fri()));
    verify_gates(&statement, proof, &public, quick_fri(), root)
}

#[test]
fn a_value_above_sixteen_bits_fails_its_range_check() {
    let honest = ranged::<QM31>(5);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&ranged::<NoValue>(5)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    prove_and_verify(&program, &verifier, &wires, &|_| {})
        .expect("the honest range check verifies");

    let x = program.ranges[0];
    let statement = GateStatement::new(&program).expect("the program lays out");
    let row = statement
        .layout
        .ranges
        .iter()
        .position(|&wire| wire == x)
        .expect("the wire is checked");
    let index = trace_storage_index(row, statement.layout.range_log());
    let value = 70_000_u32;
    wires[x as usize] = M31::from(value);
    let bytes = move |base: &mut BaseColumns| {
        base.range[0][index] = value & 0xff;
        base.range[1][index] = value >> 8;
    };
    let error = prove_and_verify(&program, &verifier, &wires, &bytes)
        .expect_err("a value above 16 bits was accepted");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );
}

#[test]
fn a_wrong_xor_result_is_rejected() {
    let (a, b) = (0x1234_5678_u32, 0x0f0f_a5a5_u32);
    let honest = xored::<QM31>(a, b);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&xored::<NoValue>(a, b)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    prove_and_verify(&program, &verifier, &wires, &|_| {}).expect("the honest xor verifies");

    let row = program.xors[0];
    let wrong = (wires[row.inputs[0] as usize].0 ^ wires[row.inputs[1] as usize].0) ^ 1;
    wires[row.out as usize] = M31::from(wrong);
    let index = trace_storage_index(
        0,
        GateStatement::new(&program)
            .expect("the program lays out")
            .layout
            .xor_log(),
    );
    let bytes = move |base: &mut BaseColumns| {
        base.xor[4][index] = wrong & 0xff;
        base.xor[5][index] = wrong >> 8;
    };
    let error = prove_and_verify(&program, &verifier, &wires, &bytes)
        .expect_err("a wrong xor result was accepted");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );
}

/// A cheating prover writes an assignment that violates a range and an xor row without any tamper of
/// its own: the trace is built, and only the verifier rejects.
#[test]
fn an_unchecked_prover_writes_invalid_rows_and_the_verifier_rejects() {
    let honest = ranged::<QM31>(5);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&ranged::<NoValue>(5)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    wires[program.ranges[0] as usize] = M31::from(1_u32 << 20);
    let error = prove_and_verify(&program, &verifier, &wires, &|_| {})
        .expect_err("an invalid range row passed");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );

    let (a, b) = (0x1234_5678_u32, 0x0f0f_a5a5_u32);
    let honest = xored::<QM31>(a, b);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&xored::<NoValue>(a, b)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    wires[program.xors[0].inputs[0] as usize] = M31::from(1_u32 << 17);
    let error = prove_and_verify(&program, &verifier, &wires, &|_| {})
        .expect_err("an invalid xor row passed");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );
}

/// Proof mode for rejection tests. Release mode uses the Q1 wire verifier.
#[derive(Clone, Copy)]
enum Protocol {
    Quick,
    Release,
}

impl Protocol {
    fn blinding(self) -> Blinding {
        match self {
            Self::Quick => Blinding::PRODUCTION,
            Self::Release => Blinding::Q1,
        }
    }

    fn prove_and_verify(
        self,
        witnessed: &GateProgram,
        verifier: &GateProgram,
        wires: &[M31],
        tamper: &dyn Fn(&mut BaseColumns),
    ) -> Result<(), String> {
        if let Self::Quick = self {
            return prove_and_verify(witnessed, verifier, wires, tamper);
        }
        let profile = q1_profile();
        let statement = GateStatement::with_blinding(witnessed, profile.blinding)
            .expect("the program lays out");
        let public = public_of(witnessed, wires);
        let inputs = GateProverInputs {
            wires,
            public: &public,
            blinding_seed: [3; 32],
            tamper: Some(tamper),
            unchecked: true,
        };
        let proof =
            prove_gates(&statement, inputs, profile).map_err(|error| format!("prover: {error}"))?;
        let bytes = encode_proof(&proof, &profile).map_err(|error| format!("prover: {error}"))?;
        let statement =
            GateStatement::with_blinding(verifier, profile.blinding).expect("the program lays out");
        let preprocessed_root =
            statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
        let key = VerifierKey {
            shape: statement.shape().clone(),
            preprocessed_root,
        };
        verify_private_transfer(&key, &bytes, &public)
    }
}

fn bump(cell: &mut u32, by: i64) {
    const P: i64 = (1 << 31) - 1;
    *cell = (i64::from(*cell) + by).rem_euclid(P) as u32;
}

/// The reserved entries of the table belong to blinding pairs. Their first coordinate is above any
/// byte, but a cell of an xor row can hold it too, and `256 * 2^24` wraps to 2 in the field: a
/// cheating prover could split a small wire into a low byte and a reserved "high byte" and so make
/// a false xor result pass. The lookups must not reach those entries at all.
fn reserved_entry_forgery(protocol: Protocol) {
    let (a, b) = (5_u32, 0x12_u32);
    let honest = xored::<QM31>(a, b);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&xored::<NoValue>(a, b)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    protocol
        .prove_and_verify(&program, &verifier, &wires, &|_| {})
        .expect("the honest xor verifies");

    let statement =
        GateStatement::with_blinding(&program, protocol.blinding()).expect("the program lays out");
    let table = statement.layout.blinding.table;
    assert!(
        table.pairs > table.claims,
        "the layout has a reserved row that is no claim"
    );
    let row = program
        .xors
        .iter()
        .position(|xor| {
            wires[xor.inputs[0] as usize].0 == a && wires[xor.inputs[1] as usize].0 == b
        })
        .expect("the fixture has this xor");
    // A = a0 + 256 * R with R = 2^24: the field value of `a` stays 5, its "bytes" are 3 and R.
    let (a0, a1) = (a - 2, TABLE_RESERVED_ENTRY + table.pair_address(0) as u32);
    assert_eq!((M31::from(a0) + M31::from(256_u32) * M31::from(a1)).0, a);
    let wrong = a0 ^ b;
    assert_ne!(wrong, a ^ b, "the result is false");

    let changed = program.xors[row].out;
    wires[changed as usize] = M31::from(wrong);
    for xor in &program.xors {
        if xor.inputs[..2].contains(&changed) {
            let (left, right) = (
                wires[xor.inputs[0] as usize].0,
                wires[xor.inputs[1] as usize].0,
            );
            wires[xor.out as usize] = M31::from(left ^ right);
        }
    }

    let xor_log = statement.layout.xor_log();
    let table_log = statement.layout.table_log();
    let xor_index = trace_storage_index(row, xor_log);
    let table_index = move |row: usize| trace_storage_index(row, table_log);
    let cheat = move |base: &mut BaseColumns| {
        base.xor[0][xor_index] = a0;
        base.xor[1][xor_index] = a1;
        base.xor[4][xor_index] = wrong;
        base.xor[5][xor_index] = 0;
        // The honest counts for (5, 0x12) and (0, 0) move to (3, 0x12) and the reserved row.
        bump(&mut base.table[0][table_index((a + (b << 8)) as usize)], -1);
        bump(&mut base.table[0][table_index(0)], -1);
        bump(&mut base.table[0][table_index((a0 + (b << 8)) as usize)], 1);
        bump(&mut base.table[0][table_index(TABLE_ENTRIES)], 1);
    };
    let error = protocol
        .prove_and_verify(&program, &verifier, &wires, &cheat)
        .expect_err("a false xor passed through a reserved table entry");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );
}

/// The sink holds the opposite of every converted table pair, with a value cell of its own: under the
/// table's relation its added row offers `(R, v, 0)` for any `v`. A cheating prover that fills the
/// high bytes of an xor row with such an entry and empties the pair passes any high byte of `b`, and
/// an `a` far above 16 bits.
fn sink_entry_forgery(protocol: Protocol) {
    let (a, b) = (5_u32, 0x3412_u32);
    let honest = xored::<QM31>(a, b);
    let program = lower(&honest).expect("the circuit lowers");
    let verifier = lower(&xored::<NoValue>(a, b)).expect("the circuit lowers");
    let mut wires = program.wire_values(&values_of(&honest));
    protocol
        .prove_and_verify(&program, &verifier, &wires, &|_| {})
        .expect("the honest xor verifies");

    let statement =
        GateStatement::with_blinding(&program, protocol.blinding()).expect("the program lays out");
    let blinding = statement.layout.blinding;
    let (entry, (_, reserved, _)) = claim_entries(&blinding)
        .into_iter()
        .enumerate()
        .find(|(_, (_, added, _))| (TABLE_RESERVED_ENTRY..TABLE_CLAIM_ENTRY).contains(added))
        .expect("a converted table pair");
    let pair = blinding.table.pairs - 1;
    assert_eq!(
        reserved,
        TABLE_RESERVED_ENTRY + blinding.table.pair_address(pair) as u32
    );
    let row = program
        .xors
        .iter()
        .position(|xor| {
            wires[xor.inputs[0] as usize].0 == a && wires[xor.inputs[1] as usize].0 == b
        })
        .expect("the fixture has this xor");
    let xor = program.xors[row];
    let (a0, b0, b1) = (3_u32, b & 0xff, b >> 8);
    let forged = (M31::from(a0) + M31::from(256_u32) * M31::from(reserved)).0;
    let wrong = a0 ^ b0;
    wires[xor.inputs[0] as usize] = M31::from(forged);
    wires[xor.out as usize] = M31::from(wrong);
    for other in &program.xors {
        if other.inputs[..2].contains(&xor.out) {
            let (left, right) = (
                wires[other.inputs[0] as usize].0,
                wires[other.inputs[1] as usize].0,
            );
            wires[other.out as usize] = M31::from(left ^ right);
        }
    }
    assert_eq!(
        program.first_violation(&wires),
        None,
        "every gate row still holds"
    );
    assert_eq!(
        component_violations(&program, &wires),
        vec![format!("xor into wire {}", xor.out)]
    );

    let logs = statement.logs();
    let xor_index = trace_storage_index(row, logs[2]);
    let table_index = move |row: usize| trace_storage_index(row, logs[3]);
    let sink_index = move |row: usize| trace_storage_index(row, logs[6]);
    let cheat = move |base: &mut BaseColumns| {
        base.xor[0][xor_index] = a0;
        base.xor[1][xor_index] = reserved;
        base.xor[5][xor_index] = 0;
        // The low bytes move from the honest split of `forged` to (3, 0x12); the high bytes need no
        // byte entry.
        bump(
            &mut base.table[0][table_index((forged & 0xff) as usize + ((b0 as usize) << 8))],
            -1,
        );
        bump(
            &mut base.table[0][table_index((a0 + (b0 << 8)) as usize)],
            1,
        );
        base.table[0][table_index(TABLE_ENTRIES + 2 * pair)] = 0;
        base.table[0][table_index(TABLE_ENTRIES + 2 * pair + 1)] = 0;
        let (added, removed) = (sink_index(2 * entry), sink_index(2 * entry + 1));
        for (column, value) in [b1, 1, 0, 0, 0].into_iter().enumerate() {
            base.sink[column][added] = value;
            base.sink[column][removed] = 0;
        }
    };
    let error = protocol
        .prove_and_verify(&program, &verifier, &wires, &cheat)
        .expect_err("a false xor passed through a sink entry");
    assert!(
        !error.starts_with("prover:"),
        "the prover refused instead of the verifier: {error}"
    );
}

#[test]
fn a_reserved_table_entry_cannot_stand_in_for_a_byte() {
    reserved_entry_forgery(Protocol::Quick);
}

#[test]
fn a_sink_entry_cannot_stand_in_for_a_byte() {
    sink_entry_forgery(Protocol::Quick);
}

#[test]
fn the_release_protocol_refuses_a_reserved_table_entry_as_a_byte() {
    reserved_entry_forgery(Protocol::Release);
}

#[test]
fn the_release_protocol_refuses_a_sink_entry_as_a_byte() {
    sink_entry_forgery(Protocol::Release);
}
