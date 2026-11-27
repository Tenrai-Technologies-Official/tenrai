use circuit_common::N_RESERVED;
use circuits::{
    blake::triple_xor,
    context::{Context, FinalizedContext, Var},
    ivalue::{IValue, NoValue},
    ops::{add, eq, guess, permute, sub},
    simd::get_coord,
    wrappers::U32Wrapper,
};
use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{Row, audit, lower, one, zero};
use crate::{
    hash::sha384::{
        Byte, bit_xor, constrained_sha384_four_from_canonical_preimages, private_bytes,
    },
    mlkem768::shake128_stream::{
        ML_KEM768_MATRIX_XOF_INPUT_BYTES, constrain_mlkem768_shake128_prefix,
    },
};

fn pack<Value: IValue>(context: &mut Context<Value>, byte: &Byte) -> Var {
    let zero = context.zero();
    byte.iter().fold(zero, |acc, &bit| {
        let doubled = add(context, acc, acc);
        add(context, doubled, bit)
    })
}

fn packed_u32<Value: IValue>(context: &mut Context<Value>, value: u32) -> U32Wrapper<Var> {
    let low = guess(context, Value::from_qm31(QM31::from(value & 0xffff)));
    let high = guess(context, Value::from_qm31(QM31::from(value >> 16)));
    let imaginary = context.constant(QM31::from_m31(zero(), one(), zero(), zero()));
    let shifted = circuits::ops::mul(context, high, imaginary);
    U32Wrapper::new_unsafe(add(context, low, shifted))
}

/// One gate of every kind the scalar relation must carry over.
fn relation<Value: IValue>(context: &mut Context<Value>, seed: u8) -> [Var; N_RESERVED] {
    let message = |len: usize, salt: u8| -> Vec<u8> {
        (0..len)
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(salt ^ seed))
            .collect()
    };
    let parts = [
        message(112, 1),
        message(128, 2),
        message(181, 3),
        message(239, 4),
    ];
    let bytes = parts.each_ref().map(|part| private_bytes(context, part));
    let digests = constrained_sha384_four_from_canonical_preimages(
        context,
        bytes.each_ref().map(Vec::as_slice),
    );
    let xof_input: [Byte; ML_KEM768_MATRIX_XOF_INPUT_BYTES] =
        private_bytes(context, &message(ML_KEM768_MATRIX_XOF_INPUT_BYTES, 5))
            .try_into()
            .expect("the input length is fixed");
    let xof = constrain_mlkem768_shake128_prefix(context, &xof_input);
    let left = packed_u32(context, 0x1234_5678 ^ u32::from(seed));
    let right = packed_u32(context, 0x0f0f_a5a5);
    let none = U32Wrapper::new_unsafe(context.zero());
    let mixed = triple_xor(context, left, right, none);
    let low = get_coord(context, mixed.raw(), 0);
    let high = get_coord(context, mixed.raw(), 1);
    let flipped = bit_xor(context, digests[0][0][0], xof[0][0]);
    let doubled = add(context, flipped, flipped);
    let difference = sub(context, doubled, flipped);
    eq(context, difference, flipped);
    let (first, second) = (pack(context, &digests[1][47]), pack(context, &xof[167]));
    let swapped = permute(context, &[first, second], |values| {
        vec![values[1], values[0]]
    });
    [
        pack(context, &digests[0][0]),
        swapped[0],
        pack(context, &digests[2][1]),
        pack(context, &digests[3][46]),
        pack(context, &xof[0]),
        swapped[1],
        *low.raw(),
        *high.raw(),
    ]
}

pub(super) fn finalized<Value: IValue>(seed: u8) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let outputs = relation(&mut context, seed);
    context.set_outputs(&outputs);
    context.finalize(false)
}

pub(super) fn values_of(context: &FinalizedContext<QM31>) -> Vec<QM31> {
    let values = context.values();
    (0..values.len()).map(|index| values[index]).collect()
}

#[test]
fn honest_values_satisfy_the_lowered_rows() {
    let context = finalized::<QM31>(1);
    context.validate_circuit();
    let program = lower(&context).expect("the fixture lowers");
    let report = audit(&context, &program).expect("every gate follows from the program");
    let values = values_of(&context);
    let wires = program.wire_values(&values);
    assert_eq!(program.first_violation(&wires), None);
    assert_eq!(program.first_mismatch(&wires, &values), None);
    assert!(report.identities > 0 && report.rows > 0);
    println!(
        "{} rows from {} gates, {} live wires, {report:?}",
        program.rows.len(),
        context.circuit().n_qm31_ops_rows() + context.circuit().eq.len(),
        program.n_live,
    );
}

#[test]
fn the_program_does_not_depend_on_the_values() {
    let witnessed = lower(&finalized::<QM31>(2)).expect("the fixture lowers");
    let other = lower(&finalized::<QM31>(3)).expect("the fixture lowers");
    let topology = lower(&finalized::<NoValue>(2)).expect("the fixture lowers");
    assert_eq!(witnessed.rows, topology.rows);
    assert_eq!(witnessed.rows, other.rows);
    assert_eq!(witnessed.ranges, topology.ranges);
    assert_eq!(witnessed.xors, topology.xors);
    assert_eq!(witnessed.multisets, topology.multisets);
    assert_eq!(witnessed.public, topology.public);
    assert_eq!(witnessed.n_addresses, topology.n_addresses);
}

/// A row is only needed if removing it loses a gate, so the audit must notice
/// each removed row that it reported as used.
#[test]
fn the_audit_notices_a_lost_or_changed_row() {
    let context = finalized::<QM31>(4);
    let mut program = lower(&context).expect("the fixture lowers");
    audit(&context, &program).expect("the program is complete");
    let n_rows = program.rows.len();
    let stride = (n_rows / 400).max(1);
    let (mut lost, mut kept) = (0, 0);
    for index in (0..n_rows).step_by(stride) {
        let original: Row = program.rows[index];
        program.rows[index].k += one();
        assert!(
            audit(&context, &program).is_err(),
            "changed row {index} went unnoticed"
        );
        program.rows[index] = original;
        program.rows.swap_remove(index);
        if audit(&context, &program).is_err() {
            lost += 1;
        } else {
            kept += 1;
        }
        program.rows.push(original);
        let last = program.rows.len() - 1;
        program.rows.swap(index, last);
    }
    assert!(lost > 0);
    println!("removing a row: {lost} noticed, {kept} implied by another row");
}

#[test]
fn the_audit_notices_changed_forms_and_wires() {
    let context = finalized::<QM31>(5);
    let mut program = lower(&context).expect("the fixture lowers");
    let n_vars = program.forms.len();
    let wires = program.n_live;
    let (mut noticed, mut unused) = (0, 0);
    for var in (0..n_vars).step_by(n_vars / 300 + 1) {
        let original = program.forms[var];
        if original.is_constant() {
            continue;
        }
        program.forms[var].offset += M31::from(1_u32);
        if audit(&context, &program).is_err() {
            noticed += 1;
        } else {
            unused += 1;
        }
        program.forms[var] = original;
    }
    assert!(noticed > 0);
    println!("changing a form: {noticed} noticed, {unused} variables without a gate");
    let original = program.ranges[0];
    program.ranges[0] = (original + 1) % wires;
    assert!(
        audit(&context, &program).is_err(),
        "a moved range check went unnoticed"
    );
    program.ranges[0] = original;

    let original = program.xors[0];
    program.xors[0].out = (original.out + 1) % wires;
    assert!(
        audit(&context, &program).is_err(),
        "a moved xor output went unnoticed"
    );
    program.xors[0] = original;

    let original = program.sha[0].block[3][1];
    program.sha[0].block[3][1] = (original + 1) % wires;
    assert!(
        audit(&context, &program).is_err(),
        "a moved SHA-512 limb went unnoticed"
    );
    program.sha[0].block[3][1] = original;

    let original = program.keccak[0].output_base;
    program.keccak[0].output_base += 1;
    assert!(
        audit(&context, &program).is_err(),
        "a moved Keccak call went unnoticed"
    );
    program.keccak[0].output_base = original;

    let original = program.public[0];
    program.public[0][0].offset += M31::from(1_u32);
    assert!(
        audit(&context, &program).is_err(),
        "a changed public output went unnoticed"
    );
    program.public[0] = original;
    audit(&context, &program).expect("the restored program is complete");
}

/// Bits of two bytes, packed big-endian into a 16-bit limb and little-endian into another, and a
/// third pack that splits the first byte, so that the atoms are the two halves and the second byte.
fn packed_bytes<Value: IValue>(context: &mut Context<Value>, value: [u8; 2]) -> [Var; 3] {
    let bytes = private_bytes(context, &value);
    for byte in &bytes {
        for &bit in byte {
            context.require_boolean_once(bit);
        }
    }
    let weight = context.constant(QM31::from(256_u32));
    let first = pack(context, &bytes[0]);
    let second = pack(context, &bytes[1]);
    let shifted = circuits::ops::mul(context, first, weight);
    let big = add(context, shifted, second);
    let shifted = circuits::ops::mul(context, second, weight);
    let little = add(context, shifted, first);
    let zero = context.zero();
    let half: Byte = std::array::from_fn(|bit| if bit < 4 { zero } else { bytes[0][bit] });
    let high = pack(context, &half);
    [big, little, high]
}

fn digit_fixture<Value: IValue>(value: [u8; 2]) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let outputs = packed_bytes(&mut context, value);
    let zero = context.zero();
    let mut all = [zero; N_RESERVED];
    all[..3].copy_from_slice(&outputs);
    context.set_outputs(&all);
    context.finalize(false)
}

fn boolean_rows(program: &super::GateProgram) -> usize {
    program
        .rows
        .iter()
        .filter(|row| row.m != zero() && row.wires[0] == row.wires[1])
        .count()
}

#[test]
fn bits_that_are_only_packed_become_range_checked_atoms() {
    let context = digit_fixture::<QM31>([0xa5, 0x3c]);
    let program = lower(&context).expect("the fixture lowers");
    audit(&context, &program).expect("every gate follows from the program");
    let widths: Vec<usize> = program
        .digits
        .atoms
        .iter()
        .map(|atom| atom.digits.len())
        .collect();
    assert_eq!(
        widths.iter().sum::<usize>(),
        16,
        "all 16 bits leave the program"
    );
    assert!(
        widths.contains(&4),
        "the split byte falls apart at the split: {widths:?}"
    );
    assert!(
        widths.contains(&8),
        "the other byte stays whole: {widths:?}"
    );
    assert_eq!(boolean_rows(&program), 0, "no Boolean row is left");
    let values = values_of(&context);
    let wires = program.wire_values(&values);
    assert_eq!(program.first_violation(&wires), None);
    assert_eq!(program.first_mismatch(&wires, &values), None);
    assert!(super::component_violations(&program, &wires).is_empty());
}

#[test]
fn a_bit_with_another_use_stays_a_bit() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let bytes = private_bytes(&mut context, &[0xa5]);
    let product = circuits::ops::mul(&mut context, bytes[0][0], bytes[0][1]);
    for &bit in &bytes[0] {
        context.require_boolean_once(bit);
    }
    let packed = pack(&mut context, &bytes[0]);
    let none = context.zero();
    let mut outputs = [none; N_RESERVED];
    outputs[0] = packed;
    outputs[1] = product;
    context.set_outputs(&outputs);
    let context = context.finalize(false);
    let program = lower(&context).expect("the fixture lowers");
    audit(&context, &program).expect("every gate follows from the program");
    let digits: usize = program
        .digits
        .atoms
        .iter()
        .map(|atom| atom.digits.len())
        .sum();
    assert_eq!(digits, 6, "only the bits without a product become digits");
    assert_eq!(
        boolean_rows(&program),
        2,
        "the bits in the product keep their rows"
    );
}

/// The range checks accept an atom exactly over its range.
#[test]
fn an_atom_is_accepted_exactly_over_its_range() {
    let context = digit_fixture::<QM31>([0xa5, 0x3c]);
    let program = lower(&context).expect("the fixture lowers");
    let honest = program.wire_values(&values_of(&context));
    for atom in &program.digits.atoms {
        let width = atom.digits.len();
        let passes = |value: u32| {
            let mut wires = honest.clone();
            wires[atom.wire as usize] = M31::from(value);
            if let Some(scaled) = atom.scaled {
                wires[scaled as usize] = M31::from(value) * M31::from(1_u32 << (16 - width));
            }
            program
                .ranges
                .iter()
                .all(|&wire| wires[wire as usize].0 < 1 << 16)
        };
        assert!(passes((1 << width) - 1));
        assert!(
            !passes(1 << width),
            "an atom of {width} bits took a value above its range"
        );
        assert!(!passes(0x7fff_fffe), "a value near the field size passed");
    }
}

fn audit_fails(change: impl Fn(&mut super::GateProgram)) -> bool {
    let context = digit_fixture::<QM31>([0xa5, 0x3c]);
    let mut program = lower(&context).expect("the fixture lowers");
    audit(&context, &program).expect("the honest program passes");
    change(&mut program);
    audit(&context, &program).is_err()
}

#[test]
fn the_audit_refuses_any_change_of_the_digit_certificate() {
    assert!(
        audit_fails(|program| {
            let atom = program
                .digits
                .atoms
                .iter()
                .find(|atom| atom.scaled.is_some())
                .expect("a narrow atom");
            let scaled = atom.scaled;
            program.ranges.retain(|&wire| Some(wire) != scaled);
        }),
        "an atom without its scaled range check"
    );
    assert!(
        audit_fails(|program| {
            let wire = program.digits.atoms[0].wire;
            program.ranges.retain(|&other| other != wire);
        }),
        "an atom without its range check"
    );
    assert!(
        audit_fails(|program| {
            let atom = program
                .digits
                .atoms
                .iter_mut()
                .find(|atom| atom.scaled.is_some())
                .expect("a narrow atom");
            atom.scaled = None;
        }),
        "a narrow atom that claims not to need the second check"
    );
    assert!(
        audit_fails(|program| {
            let (_, terms) = program
                .digits
                .expansions
                .iter_mut()
                .find(|(_, terms)| terms.len() > 1)
                .expect("a packing");
            let exponent = terms[0].1;
            terms[0].1 = terms[1].1;
            terms[1].1 = exponent;
        }),
        "two digits exchanged in an expansion"
    );
    assert!(
        audit_fails(|program| {
            let (_, terms) = program
                .digits
                .expansions
                .iter_mut()
                .find(|(_, terms)| terms.len() > 1)
                .expect("a packing");
            terms[0].1 += 1;
        }),
        "a digit at another weight"
    );
    assert!(
        audit_fails(|program| {
            let row = program
                .digits
                .removed
                .iter_mut()
                .find(|row| row.m == zero())
                .expect("a removed sum");
            row.l += one();
        }),
        "a removed row that does not follow"
    );
    assert!(
        audit_fails(|program| {
            program.digits.atoms[0].digits[0] = 0;
        }),
        "a digit that is a live wire"
    );
    assert!(
        audit_fails(|program| {
            program.digits.atoms.remove(0);
        }),
        "an atom without a record"
    );
    assert!(
        audit_fails(|program| {
            let step = program
                .digits
                .steps
                .first()
                .map(|step| step.1)
                .expect("a packing step");
            program.rows.retain(|row| *row != step);
        }),
        "a packing step that is not in the program"
    );
}

/// A narrow atom may not hide a value above the field through its scaled wire.
#[test]
fn the_scaled_check_cannot_wrap() {
    for width in 2..16_u32 {
        let largest = u64::from(u16::MAX) * (1_u64 << (16 - width));
        assert!(largest < u64::from(stwo::core::fields::m31::P));
    }
}
