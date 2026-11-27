//! Decode the wallet's ENTER and EXIT prover records. Check the anchor, resource
//! schedule and reconstructed statement before proving. ENTER derives the output
//! capsules. EXIT carries the owner secret and source openings.

use serde_json::Value;

use crate::capsule::witness::{TSP2_CAPSULE_BYTES, TSP2_CAPSULE_NONCE_BYTES};
use crate::hash::sha384::SHA384_DIGEST_BYTES;
use crate::mlkem768::hash_frontend::ML_KEM768_ENCAPSULATION_SEED_BYTES;
use crate::prover::class_statement::{DESTINATION_LOCK_BYTES, EnterStatement, ExitStatement};
use crate::prover::input::{
    Sources, anchor, count, decimal, field, hex, recipient, require_output_digests, sources,
};
use crate::relation::anchor::recipient_record_digest_reference;
use crate::relation::enter::EnterWitness;
use crate::relation::exit::ExitWitness;
use crate::relation::full::{
    FullRelationHistoricAnchor, FullRelationOutputWitness, FullRelationResourceScheduleWitness,
    FullRelationStatementContext, output_capsule_digest_reference,
    output_note_commitment_reference, output_note_id_reference, resource_schedule_digest_reference,
};
use crate::relation::segmented::{floor_witness, seal_output, value_limbs};
use crate::relation::source_leaf::source_nullifier_reference;
use crate::{balance::LIMBS, balance::balance_carry_codes};

/// The format of an ENTER's prover input.
pub const ENTER_INPUT_FORMAT: &str = "tenrai-tsp2-enter-input-1";
/// The format of an EXIT's prover input.
pub const EXIT_INPUT_FORMAT: &str = "tenrai-tsp2-exit-input-1";

fn require_format(input: &Value, format: &str) -> Result<(), String> {
    if field(input, "format")?.as_str() != Some(format) {
        return Err(format!("this prover input is not {format}"));
    }
    Ok(())
}

fn height(value: &Value, name: &str) -> Result<u64, String> {
    count(field(value, name)?, name)
}

/// The statement fields every class shares, as the record states them.
fn statement_context(
    class: &Value,
    chain_id: [u8; SHA384_DIGEST_BYTES],
    private_state_root: [u8; SHA384_DIGEST_BYTES],
    resource_schedule_digest: [u8; SHA384_DIGEST_BYTES],
) -> Result<FullRelationStatementContext, String> {
    let anchor = field(class, "anchor")?;
    Ok(FullRelationStatementContext {
        chain_id,
        suite_binding_digest: hex(
            field(class, "suite_binding_digest")?,
            "suite_binding_digest",
        )?,
        protocol_version: u16::try_from(height(class, "protocol_version")?)
            .map_err(|_| "protocol_version is not a u16")?,
        rules_hash: hex(field(class, "rules_hash")?, "rules_hash")?,
        resource_schedule_digest,
        valid_from_height: height(class, "valid_from_height")?,
        valid_until_height: height(class, "valid_until_height")?,
        intent_nonce: hex(field(class, "intent_nonce")?, "intent_nonce")?,
        historic_anchor: FullRelationHistoricAnchor {
            height: height(anchor, "height")?,
            cut_id: hex(field(anchor, "cut_id")?, "anchor cut_id")?,
            state_root: hex(field(anchor, "state_root")?, "anchor state_root")?,
            private_state_root,
        },
    })
}

/// Refuses a record whose statement or digest is not the one the witness rebuilt.
fn require_statement(
    class: &Value,
    bytes: &[u8],
    digest: [u8; SHA384_DIGEST_BYTES],
) -> Result<(), String> {
    let statement: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    if field(class, "statement")?.as_str() != Some(statement.as_str()) {
        return Err("the witness proves another statement than the input states".into());
    }
    if hex::<SHA384_DIGEST_BYTES>(field(class, "statement_digest")?, "statement_digest")? != digest
    {
        return Err("the statement does not have the stated digest".into());
    }
    Ok(())
}

fn padded<const N: usize>(values: [[u16; LIMBS]; N]) -> [[u16; LIMBS]; 2] {
    std::array::from_fn(|index| values.get(index).copied().unwrap_or([0; LIMBS]))
}

/// The witness of the ENTER `input` describes, with `OUTPUTS` notes. `random` fills the internal
/// link and continuation blindings; they never leave the proof.
pub(crate) fn enter_witness_from_input<const OUTPUTS: usize>(
    input: &Value,
    random: &mut dyn FnMut(&mut [u8]),
) -> Result<EnterWitness<OUTPUTS>, String> {
    require_format(input, ENTER_INPUT_FORMAT)?;
    let chain_id = hex(field(input, "chain_id")?, "chain_id")?;
    let private_state_root = hex(
        field(input, "expected_private_state_root")?,
        "expected_private_state_root",
    )?;
    let anchor = anchor(field(input, "anchor")?)?;
    let note_tree_root = hex(field(input, "note_tree_root")?, "note_tree_root")?;
    let enter = field(input, "enter")?;

    let resource_schedule = FullRelationResourceScheduleWitness {
        canonical_bytes: hex(field(enter, "resource_schedule")?, "resource_schedule")?,
    };
    let schedule_digest = resource_schedule_digest_reference(resource_schedule);
    if schedule_digest
        != hex::<SHA384_DIGEST_BYTES>(
            field(enter, "resource_schedule_digest")?,
            "resource_schedule_digest",
        )?
    {
        return Err("the resource schedule does not have the stated digest".into());
    }
    let context = statement_context(enter, chain_id, private_state_root, schedule_digest)?;
    let fee = value_limbs(decimal(field(enter, "fee_atoms")?, "fee_atoms")?);
    let entered = value_limbs(decimal(field(enter, "entered_atoms")?, "entered_atoms")?);
    let entries = field(enter, "outputs")?
        .as_array()
        .ok_or("outputs is not a list")?;
    if entries.len() != OUTPUTS {
        return Err(format!(
            "the input creates {} notes, this circuit {OUTPUTS}",
            entries.len()
        ));
    }

    let minimum = resource_schedule.minimum_note_value_atoms();
    let mut outputs = [FullRelationOutputWitness {
        note_id: [0; SHA384_DIGEST_BYTES],
        value_atoms: [0; LIMBS],
        recipient_record_digest: [0; SHA384_DIGEST_BYTES],
        owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
        note_blinding: [0; 32],
        capsule_bytes: [0; TSP2_CAPSULE_BYTES],
        floor_remainder: [0; LIMBS],
        floor_borrow_bits: [0; LIMBS],
    }; OUTPUTS];
    let mut recipients = Vec::with_capacity(OUTPUTS);
    for (output, entry) in outputs.iter_mut().zip(entries) {
        let record = recipient(
            field(entry, "recipient_membership")?,
            "recipient_membership",
        )?;
        output.value_atoms = value_limbs(decimal(field(entry, "value_atoms")?, "value_atoms")?);
        (output.floor_remainder, output.floor_borrow_bits) =
            floor_witness(output.value_atoms, minimum)?;
        output.note_blinding = hex(field(entry, "note_blinding")?, "note_blinding")?;
        output.recipient_record_digest = recipient_record_digest_reference(&record);
        output.owner_authorization_commitment = record.owner_authorization_commitment;
        recipients.push(record);
    }

    let mut witness = EnterWitness {
        statement: EnterStatement {
            context,
            fee,
            entered,
            inputs_digest: hex(field(enter, "inputs_digest")?, "inputs_digest")?,
            outputs: [[[0; SHA384_DIGEST_BYTES]; 2]; OUTPUTS],
        },
        resource_schedule,
        anchor,
        note_tree_root,
        outputs,
        recipients: recipients.try_into().map_err(|_| "the output count")?,
        recipient_input_link_blindings: [[0; 32]; OUTPUTS],
        recipient_continuation_blindings: [[[0; 32]; 8]; OUTPUTS],
        encapsulation_seeds: [[0; ML_KEM768_ENCAPSULATION_SEED_BYTES]; OUTPUTS],
        capsule_contexts: [[0; SHA384_DIGEST_BYTES]; OUTPUTS],
        carry_codes: [0; LIMBS],
    };
    witness
        .recipient_input_link_blindings
        .iter_mut()
        .for_each(|blinding| random(blinding));
    witness
        .recipient_continuation_blindings
        .iter_mut()
        .flatten()
        .for_each(|blinding| random(blinding));
    witness.carry_codes = balance_carry_codes(
        [entered, [0; LIMBS]],
        padded(witness.outputs.map(|output| output.value_atoms)),
        fee,
    )?;

    // The note IDs follow from the intent: every statement field before the outputs.
    let intent = witness.statement.intent();
    let suite = context.suite_binding_digest;
    for (index, entry) in entries.iter().enumerate() {
        let output = &mut witness.outputs[index];
        output.note_id = output_note_id_reference(intent, index as u8);
        if output.note_id != hex::<SHA384_DIGEST_BYTES>(field(entry, "note_id")?, "note_id")? {
            return Err(format!(
                "output {index} has another note id than the input states"
            ));
        }
        witness.encapsulation_seeds[index] =
            hex(field(entry, "encapsulation_seed")?, "encapsulation_seed")?;
        let nonce: [u8; TSP2_CAPSULE_NONCE_BYTES] = hex(field(entry, "nonce")?, "nonce")?;
        witness.capsule_contexts[index] = seal_output(
            chain_id,
            suite,
            output,
            &witness.recipients[index],
            witness.encapsulation_seeds[index],
            nonce,
        )
        .map_err(|error| format!("output {index}: {error}"))?;
        let capsule: [u8; TSP2_CAPSULE_BYTES] = hex(field(entry, "capsule")?, "capsule")?;
        if output.capsule_bytes != capsule {
            return Err(format!(
                "output {index} does not seal to the capsule the input states"
            ));
        }
        let commitment = output_note_commitment_reference(chain_id, suite, *output);
        let capsule_digest = output_capsule_digest_reference(chain_id, suite, commitment, *output);
        require_output_digests(entry, index, commitment, capsule_digest)?;
        witness.statement.outputs[index] = [commitment, capsule_digest];
    }
    require_statement(
        enter,
        &witness.statement.bytes(),
        witness.statement.digest(),
    )?;
    Ok(witness)
}

/// The witness of the EXIT `input` describes, from `SOURCES` notes. `random` fills the internal
/// path links; they never leave the proof.
pub(crate) fn exit_witness_from_input<const SOURCES: usize>(
    input: &Value,
    random: &mut dyn FnMut(&mut [u8]),
) -> Result<ExitWitness<SOURCES>, String> {
    require_format(input, EXIT_INPUT_FORMAT)?;
    let mut note_links = [[0_u8; 32]; SOURCES];
    let mut record_links = [[0_u8; 32]; SOURCES];
    note_links
        .iter_mut()
        .chain(record_links.iter_mut())
        .for_each(|blinding| random(blinding));
    let Sources {
        sources: opened,
        anchor,
        chain_id,
        private_state_root,
    } = sources::<SOURCES>(input, note_links, record_links)?;
    let exit = field(input, "exit")?;
    let schedule_digest = hex(
        field(exit, "resource_schedule_digest")?,
        "resource_schedule_digest",
    )?;
    let context = statement_context(exit, chain_id, private_state_root, schedule_digest)?;
    let fee = value_limbs(decimal(field(exit, "fee_atoms")?, "fee_atoms")?);
    let amount = value_limbs(decimal(field(exit, "amount_atoms")?, "amount_atoms")?);
    let destination: [u8; DESTINATION_LOCK_BYTES] =
        hex(field(exit, "destination")?, "destination")?;
    let carry_codes = balance_carry_codes(
        padded(opened.map(|source| source.value_atoms)),
        [amount, [0; LIMBS]],
        fee,
    )?;
    let witness = ExitWitness {
        statement: ExitStatement {
            context,
            fee,
            amount,
            destination,
            nullifiers: opened.map(source_nullifier_reference),
        },
        sources: opened,
        anchor,
        carry_codes,
    };
    require_statement(exit, &witness.statement.bytes(), witness.statement.digest())?;
    Ok(witness)
}

#[cfg(test)]
mod tests;
