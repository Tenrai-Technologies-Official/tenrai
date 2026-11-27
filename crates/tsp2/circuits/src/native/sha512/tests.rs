use std::panic::{AssertUnwindSafe, catch_unwind};

use sha2::{Digest, Sha384};
use stwo::{
    core::{
        fields::{m31::M31, qm31::SecureField},
        fri::FriConfig,
        pcs::TreeVec,
    },
    prover::backend::Column,
};
use stwo_constraint_framework::{FrameworkEval, assert_constraints_on_trace};

use super::{
    BLINDING, COL_A, COL_CA, COL_E, COL_W, FIRST_POST_ROW, PRE_ROWS, ROWS_PER_CALL,
    Sha512CallTopology, Sha512CallValues, Sha512CompressEval, limb_u16, proving::*,
    sha512_base_trace, sha512_interaction_trace, sha512_preprocessed_columns, sha512_rounds,
    trace::storage_index, trace_log_size,
};
use crate::{hash::sha384::SHA384_INITIAL_STATE, native::lookups::Lookups};
use circuit_verifier::relations::CommonLookupElements;

pub(super) struct Fixture {
    pub(super) statement: Sha512Statement,
    pub(super) witness: Sha512Witness,
    pub(super) digests: Vec<[u8; 48]>,
    pub(super) last_calls: Vec<bool>,
}

fn padded_blocks(message: &[u8]) -> Vec<[u64; 16]> {
    let mut bytes = message.to_vec();
    bytes.push(0x80);
    while bytes.len() % 128 != 112 {
        bytes.push(0);
    }
    bytes.extend_from_slice(&((message.len() as u128) * 8).to_be_bytes());
    bytes
        .chunks_exact(128)
        .map(|block| {
            std::array::from_fn(|i| u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap()))
        })
        .collect()
}

pub(super) fn fixture(messages: &[Vec<u8>]) -> Fixture {
    let mut next_address = 100_u32;
    let mut allocate = || -> [u32; 4] {
        let first = next_address;
        next_address += 4;
        [first, first + 1, first + 2, first + 3]
    };
    let mut topologies = Vec::new();
    let mut calls = Vec::new();
    let mut provided = Vec::new();
    let mut provided_values = Vec::new();
    let mut public_outputs = Vec::new();
    let mut digests = Vec::new();
    let mut last_calls = Vec::new();
    for message in messages {
        let mut state_vars: [[u32; 4]; 8] = std::array::from_fn(|_| allocate());
        let mut state = SHA384_INITIAL_STATE;
        for (word, vars) in state.iter().zip(&state_vars) {
            for (limb, &address) in vars.iter().enumerate() {
                provided.push((address, 1));
                provided_values.push(limb_u16(*word, limb));
            }
        }
        let blocks = padded_blocks(message);
        for (index, block) in blocks.iter().enumerate() {
            let block_vars: [[u32; 4]; 16] = std::array::from_fn(|_| allocate());
            for (word, vars) in block.iter().zip(&block_vars) {
                for (limb, &address) in vars.iter().enumerate() {
                    provided.push((address, 1));
                    provided_values.push(limb_u16(*word, limb));
                }
            }
            let values = Sha512CallValues {
                state_in: state,
                block: *block,
            };
            let out = sha512_rounds(&values).state_out;
            let out_vars: [[u32; 4]; 8] = std::array::from_fn(|_| allocate());
            let last = index + 1 == blocks.len();
            for (index, (word, vars)) in out.iter().zip(&out_vars).enumerate() {
                let uses = 1 + u32::from(!last || index < 6);
                for (limb, &address) in vars.iter().enumerate() {
                    provided.push((address, uses));
                    provided_values.push(limb_u16(*word, limb));
                }
            }
            topologies.push(Sha512CallTopology {
                state_in: state_vars,
                block: block_vars,
                state_out: out_vars,
            });
            last_calls.push(last);
            calls.push(values);
            state_vars = out_vars;
            state = out;
        }
        for word in 0..6 {
            for limb in 0..4 {
                public_outputs.push((state_vars[word][limb], limb_u16(state[word], limb)));
            }
        }
        let mut digest = [0_u8; 48];
        for word in 0..6 {
            digest[8 * word..8 * word + 8].copy_from_slice(&state[word].to_be_bytes());
        }
        digests.push(digest);
    }
    Fixture {
        statement: Sha512Statement {
            topologies,
            provided,
            public_outputs,
        },
        witness: Sha512Witness {
            calls,
            provided_values,
        },
        digests,
        last_calls,
    }
}

pub(super) fn messages(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let length = [0, 3, 111, 112, 200, 255][i % 6] + i / 6;
            (0..length).map(|j| (j * 31 + i * 7 + 1) as u8).collect()
        })
        .collect()
}

pub(super) fn quick_fri() -> FriConfig {
    FriConfig::new(0, 0, 2, 3, 1)
}

fn seed(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn compression_matches_sha2_compress512() {
    let mut x = 0x0123_4567_89ab_cdef_u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..64 {
        let state_in: [u64; 8] = std::array::from_fn(|_| next());
        let block: [u64; 16] = std::array::from_fn(|_| next());
        let mut reference = state_in;
        let mut bytes = [0_u8; 128];
        for (i, word) in block.iter().enumerate() {
            bytes[8 * i..8 * i + 8].copy_from_slice(&word.to_be_bytes());
        }
        sha2::compress512(&mut reference, &[bytes.into()]);
        let rounds = sha512_rounds(&Sha512CallValues { state_in, block });
        assert_eq!(rounds.state_out, reference);
    }
}

#[test]
fn fixture_outputs_match_sha384_digests() {
    let messages = messages(12);
    let fixture = fixture(&messages);
    for (message, digest) in messages.iter().zip(&fixture.digests) {
        assert_eq!(&Sha384::digest(message)[..], &digest[..]);
    }
    let base = sha512_base_trace(
        &fixture.witness.calls,
        fixture.statement.sha_log_size(),
        &seed(1),
    );
    let finals: Vec<u64> = fixture
        .last_calls
        .iter()
        .zip(&base.outputs)
        .filter(|(last, _)| **last)
        .flat_map(|(_, outputs)| outputs[..6].to_vec())
        .collect();
    let expected: Vec<u64> = fixture
        .digests
        .iter()
        .flat_map(|digest| {
            digest
                .chunks_exact(8)
                .map(|word| u64::from_be_bytes(word.try_into().unwrap()))
        })
        .collect();
    assert_eq!(finals, expected);
}

/// Constraint check of the SHA component alone; returns the component's claimed sum.
fn check_constraints(
    fixture: &Fixture,
    columns: &[Vec<u32>],
    lookup_elements: &CommonLookupElements,
) -> Result<SecureField, ()> {
    let log_size = fixture.statement.sha_log_size();
    let lookup_elements = lookup_elements.clone();
    let preprocessed = sha512_preprocessed_columns(&fixture.statement.topologies, log_size);
    let mut base = sha512_base_trace(&fixture.witness.calls, log_size, &seed(2));
    base.columns = columns.to_vec();
    let (interaction, claimed_sum) =
        sha512_interaction_trace(&base, &preprocessed, &lookup_elements);
    let to_m31 = |column: &Vec<u32>| -> Vec<M31> {
        column
            .iter()
            .map(|&value| M31::from_u32_unchecked(value))
            .collect()
    };
    let pre: Vec<Vec<M31>> = preprocessed
        .iter()
        .map(|(_, column)| column.values.to_cpu())
        .collect();
    let original: Vec<Vec<M31>> = base.columns.iter().map(to_m31).collect();
    let interaction: Vec<Vec<M31>> = interaction
        .iter()
        .map(|column| column.values.to_cpu())
        .collect();
    let trees = TreeVec::new(vec![
        pre.iter().collect(),
        original.iter().collect(),
        interaction.iter().collect(),
    ]);
    let eval = Sha512CompressEval {
        log_size,
        lookups: Lookups::single(lookup_elements),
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

fn honest_columns(fixture: &Fixture) -> Vec<Vec<u32>> {
    sha512_base_trace(
        &fixture.witness.calls,
        fixture.statement.sha_log_size(),
        &seed(2),
    )
    .columns
}

#[test]
fn honest_trace_satisfies_every_constraint() {
    let fixture = fixture(&messages(6));
    let columns = honest_columns(&fixture);
    assert!(check_constraints(&fixture, &columns, &drawn_lookup_elements()).is_ok());
}

pub(super) fn cell(fixture: &Fixture, call: usize, row: usize) -> usize {
    storage_index(call * ROWS_PER_CALL + row, fixture.statement.sha_log_size())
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

fn honest(fixture: &Fixture) -> Tampered {
    Tampered {
        columns: honest_columns(fixture),
        provided_values: fixture.witness.provided_values.clone(),
    }
}

fn local(edit: impl Fn(&Fixture, &mut Vec<Vec<u32>>) + 'static) -> Tamper {
    Box::new(move |fixture| {
        let mut tampered = honest(fixture);
        edit(fixture, &mut tampered.columns);
        tampered
    })
}

fn flip(column: usize, call: usize, row: usize) -> Tamper {
    local(move |fixture, columns| {
        let index = cell(fixture, call, row);
        columns[column][index] ^= 1;
    })
}

/// Recomputes call 1 honestly from changed inputs, so only the Gate bindings can catch it.
fn recomputed(change: impl Fn(&mut Sha512CallValues) + 'static) -> Tamper {
    Box::new(move |fixture| {
        let mut calls = fixture.witness.calls.clone();
        change(&mut calls[1]);
        let log_size = fixture.statement.sha_log_size();
        Tampered {
            columns: sha512_base_trace(&calls, log_size, &seed(2)).columns,
            provided_values: fixture.witness.provided_values.clone(),
        }
    })
}

pub(super) fn tamper_cases() -> Vec<(&'static str, Tamper, Detection)> {
    use Detection::{Constraint, Lookup};
    vec![
        (
            "round A bit",
            flip(COL_A + 17, 1, PRE_ROWS + 37),
            Constraint,
        ),
        (
            "first-round E bit",
            flip(COL_E + 3, 1, PRE_ROWS),
            Constraint,
        ),
        (
            "schedule W bit",
            flip(COL_W + 50, 1, PRE_ROWS + 40),
            Constraint,
        ),
        (
            "message W bit",
            flip(COL_W + 9, 1, PRE_ROWS + 5),
            Constraint,
        ),
        ("carry bit", flip(COL_CA + 1, 1, PRE_ROWS + 20), Constraint),
        ("input state bit", flip(COL_A + 60, 1, 2), Constraint),
        (
            "feed-forward output bit",
            flip(COL_E + 33, 1, FIRST_POST_ROW + 1),
            Constraint,
        ),
        (
            "non-boolean bit",
            local(|fixture, columns| {
                columns[COL_A + 5][cell(fixture, 1, PRE_ROWS + 50)] = 2;
            }),
            Constraint,
        ),
        (
            "swapped rounds",
            local(|fixture, columns| {
                let (x, y) = (
                    cell(fixture, 1, PRE_ROWS + 30),
                    cell(fixture, 1, PRE_ROWS + 31),
                );
                for column in columns.iter_mut() {
                    column.swap(x, y);
                }
            }),
            Constraint,
        ),
        (
            "unmatched blinding entry",
            local(|fixture, columns| {
                let log_size = fixture.statement.sha_log_size();
                let index = storage_index((1 << log_size) - 1, log_size);
                columns[COL_W + 32][index] = (columns[COL_W + 32][index] + 1) % 0x7fff_ffff;
            }),
            Lookup,
        ),
        (
            "unmatched blinding numerator",
            local(|fixture, columns| {
                let log_size = fixture.statement.sha_log_size();
                let index = storage_index((1 << log_size) - 2, log_size);
                columns[COL_CA + 5][index] = (columns[COL_CA + 5][index] + 1) % 0x7fff_ffff;
            }),
            Lookup,
        ),
        (
            "consistent trace for another message word",
            recomputed(|call| call.block[3] ^= 1 << 40),
            Lookup,
        ),
        (
            "consistent trace for another input state",
            recomputed(|call| call.state_in[6] ^= 1),
            Lookup,
        ),
        (
            "changed provided value",
            Box::new(|fixture: &Fixture| {
                let mut tampered = honest(fixture);
                tampered.provided_values[40] ^= 1;
                tampered
            }),
            Lookup,
        ),
    ]
}

pub(super) fn drawn_lookup_elements() -> CommonLookupElements {
    let mut channel = crate::hash::shake256::Shake256384Channel::default();
    CommonLookupElements::draw(&mut channel)
}

fn total_sum(
    fixture: &Fixture,
    provided_values: &[u32],
    sha_sum: SecureField,
    lookup: &CommonLookupElements,
) -> SecureField {
    use stwo::core::fields::FieldExpOps;
    use stwo_constraint_framework::Relation;
    let fraction = |address: u32, value: u32| -> SecureField {
        let entry = [super::GATE_RELATION_ID, address, value, 0, 0, 0].map(M31::from);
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
    sha_sum + provided + public
}

fn zero() -> SecureField {
    SecureField::from(M31::from(0_u32))
}

#[test]
fn honest_lookup_sum_is_zero() {
    let fixture = fixture(&messages(6));
    let lookup = drawn_lookup_elements();
    let sum =
        check_constraints(&fixture, &honest_columns(&fixture), &lookup).expect("honest trace");
    assert_eq!(
        total_sum(&fixture, &fixture.witness.provided_values, sum, &lookup),
        zero()
    );
}

#[test]
fn tampered_witnesses_are_detected() {
    let fixture = fixture(&messages(6));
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
    for calls in [1, 2, 64, 1000, 1024] {
        let log_size = trace_log_size(calls);
        assert!(calls * ROWS_PER_CALL + BLINDING.rows() <= 1 << log_size);
    }
}
