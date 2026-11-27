use std::panic::{AssertUnwindSafe, catch_unwind};

use sha3::{
    Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::{
    core::{
        fields::{FieldExpOps, m31::M31, qm31::SecureField},
        pcs::TreeVec,
    },
    prover::backend::Column,
};
use stwo_constraint_framework::{FrameworkEval, Relation, assert_constraints_on_trace};

use super::{
    BLINDING, COL_A, COL_ACC, COL_B, COL_C, COL_CHI, COL_D, COL_K, KeccakCallTopology, KeccakEval,
    LANES, ROUNDS, ROWS_PER_CALL, SLICES, keccak_base_trace, keccak_interaction_trace,
    keccak_preprocessed_columns, keccak_rounds,
    proving::{KeccakStatement, KeccakWitness},
    trace_log_size,
};
use crate::{
    native::lookups::Lookups,
    native::sha512::{GATE_RELATION_ID, limb_u16, trace_storage_index as storage_index},
};
use circuit_verifier::relations::CommonLookupElements;

fn sponge(message: &[u8], rate: usize, domain: u8, output_bytes: usize) -> Vec<u8> {
    let mut padded = message.to_vec();
    padded.push(domain);
    while !padded.len().is_multiple_of(rate) {
        padded.push(0);
    }
    *padded.last_mut().unwrap() |= 0x80;
    let mut state = [0_u64; LANES];
    for block in padded.chunks(rate) {
        for (lane, bytes) in block.chunks(8).enumerate() {
            state[lane] ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        state = keccak_rounds(state).a[ROUNDS];
    }
    let mut output = Vec::new();
    loop {
        for lane in &state[..rate / 8] {
            output.extend_from_slice(&lane.to_le_bytes());
        }
        if output.len() >= output_bytes {
            output.truncate(output_bytes);
            return output;
        }
        state = keccak_rounds(state).a[ROUNDS];
    }
}

#[test]
fn permutation_matches_sha3_shake128_and_shake256() {
    for length in [0, 1, 135, 136, 137, 167, 168, 300] {
        let message: Vec<u8> = (0..length).map(|i| (i * 29 + 7) as u8).collect();
        let mut reference = [0_u8; 400];
        let mut shake = Shake256::default();
        shake.update(&message);
        shake.finalize_xof().read(&mut reference);
        assert_eq!(
            sponge(&message, 136, 0x1f, 400),
            reference,
            "SHAKE256 length {length}"
        );
        let mut shake = Shake128::default();
        shake.update(&message);
        shake.finalize_xof().read(&mut reference);
        assert_eq!(
            sponge(&message, 168, 0x1f, 400),
            reference,
            "SHAKE128 length {length}"
        );
    }
}

pub(super) struct Fixture {
    pub(super) statement: KeccakStatement,
    pub(super) witness: KeccakWitness,
}

pub(super) fn fixture(calls: usize) -> Fixture {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut topologies = Vec::new();
    let mut inputs = Vec::new();
    let mut provided = Vec::new();
    let mut provided_values = Vec::new();
    let mut public_outputs = Vec::new();
    let mut address = 1000_u32;
    for _ in 0..calls {
        let input: [u64; LANES] = std::array::from_fn(|_| next());
        let output = keccak_rounds(input).a[ROUNDS];
        let topology = KeccakCallTopology {
            input_base: address,
            output_base: address + 100,
        };
        for (base, lanes, yields) in [
            (topology.input_base, input, 1),
            (topology.output_base, output, 2),
        ] {
            for (lane, &word) in lanes.iter().enumerate() {
                for limb in 0..4 {
                    let var = base + 4 * lane as u32 + limb as u32;
                    provided.push((var, yields));
                    provided_values.push(limb_u16(word, limb));
                    if yields == 2 {
                        public_outputs.push((var, limb_u16(word, limb)));
                    }
                }
            }
        }
        topologies.push(topology);
        inputs.push(input);
        address += 200;
    }
    Fixture {
        statement: KeccakStatement {
            topologies,
            provided,
            public_outputs,
        },
        witness: KeccakWitness {
            inputs,
            provided_values,
        },
    }
}

pub(super) fn drawn_lookup_elements() -> CommonLookupElements {
    let mut channel = crate::hash::shake256::Shake256384Channel::default();
    CommonLookupElements::draw(&mut channel)
}

pub(super) fn honest_columns(fixture: &Fixture) -> Vec<Vec<u32>> {
    keccak_base_trace(
        &fixture.witness.inputs,
        fixture.statement.log_size(),
        &[2; 32],
    )
    .columns
}

fn check_constraints(
    fixture: &Fixture,
    columns: &[Vec<u32>],
    lookup_elements: &CommonLookupElements,
) -> Result<SecureField, ()> {
    let log_size = fixture.statement.log_size();
    let preprocessed = keccak_preprocessed_columns(&fixture.statement.topologies, log_size);
    let mut base = keccak_base_trace(&fixture.witness.inputs, log_size, &[2; 32]);
    base.columns = columns.to_vec();
    let (interaction, claimed_sum) =
        keccak_interaction_trace(&base, &preprocessed, lookup_elements);
    let pre: Vec<Vec<M31>> = preprocessed
        .iter()
        .map(|(_, column)| column.values.to_cpu())
        .collect();
    let original: Vec<Vec<M31>> = base
        .columns
        .iter()
        .map(|column| {
            column
                .iter()
                .map(|&value| M31::from_u32_unchecked(value))
                .collect()
        })
        .collect();
    let interaction: Vec<Vec<M31>> = interaction
        .iter()
        .map(|column| column.values.to_cpu())
        .collect();
    let trees = TreeVec::new(vec![
        pre.iter().collect(),
        original.iter().collect(),
        interaction.iter().collect(),
    ]);
    let eval = KeccakEval {
        log_size,
        lookups: Lookups::single(lookup_elements.clone()),
    };
    catch_unwind(AssertUnwindSafe(|| {
        assert_constraints_on_trace(
            &trees,
            log_size,
            |row| {
                eval.evaluate(row);
            },
            claimed_sum,
        )
    }))
    .map(|()| claimed_sum)
    .map_err(|_| ())
}

fn total_sum(
    fixture: &Fixture,
    provided_values: &[u32],
    sum: SecureField,
    lookup: &CommonLookupElements,
) -> SecureField {
    let fraction = |address: u32, value: u32| -> SecureField {
        let entry = [GATE_RELATION_ID, address, value, 0, 0, 0].map(M31::from);
        let denom: SecureField = Relation::<M31, SecureField>::combine(lookup, &entry);
        denom.inverse()
    };
    let provided: SecureField = fixture
        .statement
        .provided
        .iter()
        .zip(provided_values)
        .map(|(&(address, yields), &value)| -fraction(address, value) * M31::from(yields))
        .sum();
    let public: SecureField = fixture
        .statement
        .public_outputs
        .iter()
        .map(|&(address, value)| fraction(address, value))
        .sum();
    sum + provided + public
}

fn zero() -> SecureField {
    SecureField::from(M31::from(0_u32))
}

#[test]
fn honest_trace_satisfies_constraints_and_lookups() {
    let fixture = fixture(3);
    let lookup = drawn_lookup_elements();
    let sum =
        check_constraints(&fixture, &honest_columns(&fixture), &lookup).expect("honest trace");
    assert_eq!(
        total_sum(&fixture, &fixture.witness.provided_values, sum, &lookup),
        zero()
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Detection {
    Constraint,
    Lookup,
}

pub(super) struct Tampered {
    pub(super) columns: Vec<Vec<u32>>,
    pub(super) provided_values: Vec<u32>,
}

pub(super) type Tamper = Box<dyn Fn(&Fixture) -> Tampered>;

pub(super) fn cell(fixture: &Fixture, call: usize, block: usize, z: usize) -> usize {
    storage_index(
        call * ROWS_PER_CALL + block * SLICES + z,
        fixture.statement.log_size(),
    )
}

fn local(edit: impl Fn(&Fixture, &mut Vec<Vec<u32>>) + 'static) -> Tamper {
    Box::new(move |fixture| {
        let mut columns = honest_columns(fixture);
        edit(fixture, &mut columns);
        Tampered {
            columns,
            provided_values: fixture.witness.provided_values.clone(),
        }
    })
}

fn flip(column: usize, block: usize, z: usize) -> Tamper {
    local(move |fixture, columns| {
        let index = cell(fixture, 1, block, z);
        columns[column][index] ^= 1;
    })
}

pub(super) fn tamper_cases() -> Vec<(&'static str, Tamper, Detection)> {
    use Detection::{Constraint, Lookup};
    vec![
        ("state bit", flip(COL_A + 7, 5, 17), Constraint),
        ("parity bit", flip(COL_C + 2, 9, 40), Constraint),
        ("parity carry bit", flip(COL_K + 3, 9, 40), Constraint),
        ("theta bit", flip(COL_D + 4, 0, 0), Constraint),
        ("rho-pi bit", flip(COL_B + 12, 10, 63), Constraint),
        ("chi bit", flip(COL_CHI, 23, 31), Constraint),
        ("output state bit", flip(COL_A + 24, ROUNDS, 5), Constraint),
        ("limb accumulator", flip(COL_ACC + 3, 0, 15), Constraint),
        (
            "non-boolean bit",
            local(|fixture, columns| columns[COL_B + 3][cell(fixture, 1, 2, 9)] = 2),
            Constraint,
        ),
        (
            "swapped slices",
            local(|fixture, columns| {
                let (x, y) = (cell(fixture, 1, 7, 20), cell(fixture, 1, 7, 21));
                for column in columns.iter_mut() {
                    column.swap(x, y);
                }
            }),
            Constraint,
        ),
        (
            "consistent trace for another input",
            Box::new(|fixture: &Fixture| {
                let mut inputs = fixture.witness.inputs.clone();
                inputs[1][13] ^= 1 << 33;
                let columns =
                    keccak_base_trace(&inputs, fixture.statement.log_size(), &[2; 32]).columns;
                Tampered {
                    columns,
                    provided_values: fixture.witness.provided_values.clone(),
                }
            }),
            Lookup,
        ),
        (
            "changed provided value",
            Box::new(|fixture: &Fixture| {
                let mut provided_values = fixture.witness.provided_values.clone();
                provided_values[17] ^= 1;
                Tampered {
                    columns: honest_columns(fixture),
                    provided_values,
                }
            }),
            Lookup,
        ),
        (
            "unmatched blinding entry",
            local(|fixture, columns| {
                let log_size = fixture.statement.log_size();
                let (_, _, removed) = BLINDING.rows_at_end(log_size);
                let index = storage_index(removed + 5, log_size);
                columns[COL_ACC + 3][index] = (columns[COL_ACC + 3][index] + 1) % 0x7fff_ffff;
            }),
            Lookup,
        ),
        (
            "unmatched blinding numerator",
            local(|fixture, columns| {
                let log_size = fixture.statement.log_size();
                let (_, _, removed) = BLINDING.rows_at_end(log_size);
                let index = storage_index(removed + 9, log_size);
                columns[COL_A + 6][index] = (columns[COL_A + 6][index] + 1) % 0x7fff_ffff;
            }),
            Lookup,
        ),
    ]
}

#[test]
fn tampered_witnesses_are_detected() {
    let fixture = fixture(3);
    let lookup = drawn_lookup_elements();
    for (name, tamper, detection) in tamper_cases() {
        let tampered = tamper(&fixture);
        let result = check_constraints(&fixture, &tampered.columns, &lookup);
        match detection {
            Detection::Constraint => assert!(result.is_err(), "{name}: no constraint failed"),
            Detection::Lookup => {
                let sum = result.unwrap_or_else(|()| panic!("{name}: a constraint failed"));
                let total = total_sum(&fixture, &tampered.provided_values, sum, &lookup);
                assert_ne!(total, zero(), "{name}: the lookup sum stayed zero");
            }
        }
    }
}

#[test]
fn trace_log_size_leaves_room_for_blinding() {
    for calls in [1, 3, 150, 163] {
        assert!(calls * ROWS_PER_CALL + BLINDING.rows() <= 1 << trace_log_size(calls));
    }
}
