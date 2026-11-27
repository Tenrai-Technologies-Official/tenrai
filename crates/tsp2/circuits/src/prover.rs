//! The prover of TSP-2: one prover input in, the encoded Q1 proof out. A transfer reads a
//! `tenrai-tsp2-prover-input-1` record, an ENTER a `tenrai-tsp2-enter-input-1` and an EXIT a
//! `tenrai-tsp2-exit-input-1` record. The blinding seed and every internal blinding come from the
//! operating system.

pub(crate) mod class_input;
pub(crate) mod class_statement;
pub(crate) mod input;

use std::cell::Cell;

use circuits::context::{Context, FinalizedContext, U_VAR_IDX};
use stwo::core::fields::{m31::M31, qm31::QM31};

use crate::native::gates::release::prove_private_transfer;
use crate::native::gates::{GateStatement, lay_out_with, lower, q1_profile};
use crate::prover::class_input::{enter_witness_from_input, exit_witness_from_input};
use crate::prover::input::field;
use crate::relation::enter::enter_assignment;
use crate::relation::exit::exit_assignment;
use crate::relation::merkle_limbs::{MerkleGadget, with_merkle_gadget};
use crate::relation::segmented::{
    build_segmented_full_relation_assignment_without_blinding_in_context, witness_from_input,
};
use circuit_common::N_RESERVED;

pub use crate::prover::class_input::{ENTER_INPUT_FORMAT, EXIT_INPUT_FORMAT};
pub use crate::prover::input::PROVER_INPUT_FORMAT;

/// Runs `build` with randomness from the operating system and refuses its result if that failed.
fn with_os_randomness<T>(
    build: impl FnOnce(&mut dyn FnMut(&mut [u8])) -> Result<T, String>,
) -> Result<T, String> {
    let failed = Cell::new(false);
    let mut random = |bytes: &mut [u8]| {
        if getrandom::getrandom(bytes).is_err() {
            failed.set(true);
        }
    };
    let built = build(&mut random);
    if failed.get() {
        return Err("the operating system's random source failed".into());
    }
    built
}

fn parse(input: &[u8]) -> Result<serde_json::Value, String> {
    serde_json::from_slice(input).map_err(|error| format!("the prover input is not JSON: {error}"))
}

/// Proves the transfer a prover input describes and returns the encoded proof.
///
/// The input is refused, before any proof work, when a source note does not open with the wallet's
/// keys, when values do not balance or an output is below the note floor, or when the statement, its
/// digest, note ids, commitments or capsules it builds differ from the ones the input states.
pub fn prove_transfer(input: &[u8]) -> Result<Vec<u8>, String> {
    let input = parse(input)?;
    let (witness, boundary) = with_os_randomness(|random| witness_from_input(&input, random))?;
    let assignment = with_merkle_gadget(MerkleGadget::Limbs, || {
        build_segmented_full_relation_assignment_without_blinding_in_context(
            Context::<QM31>::new(N_RESERVED),
            witness,
            boundary,
        )
    });
    prove_assignment(assignment, "transfer")
}

/// Proves the ENTER an input describes, in the circuit of its output count.
///
/// The input is refused, before any proof work, when the entered amount is not the outputs plus the
/// fee, an output is below the note floor, or a note id, commitment, capsule or the statement differs
/// from the ones the input states.
pub fn prove_enter(input: &[u8]) -> Result<Vec<u8>, String> {
    let input = parse(input)?;
    let outputs = field(field(&input, "enter")?, "outputs")?
        .as_array()
        .map_or(0, Vec::len);
    let assignment = match outputs {
        1 => enter_assignment(&with_os_randomness(|random| {
            enter_witness_from_input::<1>(&input, random)
        })?),
        2 => enter_assignment(&with_os_randomness(|random| {
            enter_witness_from_input::<2>(&input, random)
        })?),
        _ => return Err("an ENTER creates one or two notes".into()),
    };
    prove_assignment(assignment, "ENTER")
}

/// Proves the EXIT an input describes, in the circuit of its source count.
///
/// The input is refused, before any proof work, when a source note does not open with the wallet's
/// keys, the sources do not equal the amount plus the fee, or the statement differs from the one
/// the input states.
pub fn prove_exit(input: &[u8]) -> Result<Vec<u8>, String> {
    let input = parse(input)?;
    let sources = field(&input, "sources")?.as_array().map_or(0, Vec::len);
    let assignment = match sources {
        1 => exit_assignment(&with_os_randomness(|random| {
            exit_witness_from_input::<1>(&input, random)
        })?),
        2 => exit_assignment(&with_os_randomness(|random| {
            exit_witness_from_input::<2>(&input, random)
        })?),
        _ => return Err("an EXIT spends one or two notes".into()),
    };
    prove_assignment(assignment, "EXIT")
}

/// Proves whichever input `input` is, by its format.
pub fn prove(input: &[u8]) -> Result<Vec<u8>, String> {
    let format = parse(input)?
        .get("format")
        .and_then(|format| format.as_str().map(str::to_owned));
    match format.as_deref() {
        Some(PROVER_INPUT_FORMAT) => prove_transfer(input),
        Some(ENTER_INPUT_FORMAT) => prove_enter(input),
        Some(EXIT_INPUT_FORMAT) => prove_exit(input),
        _ => Err(format!(
            "the prover reads {PROVER_INPUT_FORMAT}, {ENTER_INPUT_FORMAT} and {EXIT_INPUT_FORMAT} only"
        )),
    }
}

/// Lowers a witnessed assignment, refuses it if any row is violated, and proves it; every value of
/// the witness is zeroed before the proof is returned.
fn prove_assignment(assignment: FinalizedContext<QM31>, what: &str) -> Result<Vec<u8>, String> {
    let values = assignment.values();
    let mut values: Vec<QM31> = (0..values.len()).map(|index| values[index]).collect();
    let public: Vec<QM31> = assignment
        .circuit()
        .output
        .iter()
        .filter(|gate| gate.in0 != U_VAR_IDX)
        .map(|gate| values[gate.in0])
        .collect();
    let mut program = lower(&assignment)?;
    drop(assignment);
    let mut wires = program.wire_values(&values);
    values
        .iter_mut()
        .for_each(|value| *value = QM31::from(M31::from(0_u32)));
    if let Some(row) = program.first_violation(&wires) {
        wires.iter_mut().for_each(|wire| *wire = M31::from(0_u32));
        return Err(format!(
            "the {what} does not satisfy its relation at row {row}"
        ));
    }
    let layout = lay_out_with(&program, q1_profile().blinding)?;
    program.rows = Vec::new();
    program.forms = Vec::new();
    program.origins = Vec::new();
    program.definitions = Vec::new();
    program.wide = Default::default();
    program.digits = Default::default();
    program.composites = Vec::new();
    let statement = GateStatement::with_layout(&program, layout);
    let proof = prove_private_transfer(&statement, &wires, &public);
    wires.iter_mut().for_each(|wire| *wire = M31::from(0_u32));
    proof
}
