//! The witness of one private transfer from its prover input: every field set from the input, the
//! wallet's opened notes and fresh randomness, none from a fixture.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use libcrux_ml_kem::mlkem768;
use serde_json::Value;

use super::*;
use crate::capsule::witness::{
    TSP2_CAPSULE_CREATION_SUITE_OFFSET, TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET, TSP2_CAPSULE_NONCE_BYTES, TSP2_CAPSULE_NONCE_OFFSET,
    TSP2_CAPSULE_SEALED_OPENING_OFFSET, TSP2_CAPSULE_SUITE_ID, TSP2_CAPSULE_VERSION,
    capsule_aad_reference, capsule_aead_key_reference, capsule_context_reference,
};
use crate::prover::input::{
    PROVER_INPUT_FORMAT, Sources, decimal, field, hex, require_output_digests, sources,
};
use crate::relation::anchor::recipient_record_digest_reference;
use crate::relation::full::{
    FullRelationHistoricAnchor, FullRelationOutputWitness, FullRelationResourceScheduleWitness,
    FullRelationStatementContext, output_capsule_digest_reference,
    output_note_commitment_reference, output_note_id_reference, resource_schedule_digest_reference,
    transfer_intent_reference,
};

/// The canonical note opening of output `index`, the plaintext its capsule seals.
pub(crate) fn output_opening(
    relation: &FullRelationWitness,
    index: usize,
) -> [u8; TSP2_NOTE_OPENING_BYTES] {
    note_opening(&relation.statement.chain_id, &relation.outputs[index])
}

/// The canonical opening of one note created on `chain_id`.
pub(crate) fn note_opening(
    chain_id: &[u8; SHA384_DIGEST_BYTES],
    output: &FullRelationOutputWitness,
) -> [u8; TSP2_NOTE_OPENING_BYTES] {
    let value = value_bytes(output.value_atoms);
    let fields: [&[u8]; 6] = [
        chain_id,
        &output.note_id,
        &value,
        &output.recipient_record_digest,
        &output.owner_authorization_commitment,
        &output.note_blinding,
    ];
    let mut opening = [0; TSP2_NOTE_OPENING_BYTES];
    let mut offset = 0;
    for field in fields {
        opening[offset..offset + field.len()].copy_from_slice(field);
        offset += field.len();
    }
    opening
}

/// Seals both output capsules from their encapsulation seeds and nonces and records what the circuit
/// recomputes: the seeds and the capsule contexts.
pub(crate) fn seal_outputs(
    witness: &mut SegmentedFullRelationWitness,
    encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
    nonces: [[u8; TSP2_CAPSULE_NONCE_BYTES]; 2],
) -> Result<(), String> {
    for index in 0..2 {
        let relation = &mut witness.relation;
        let capsule_context = seal_output(
            relation.statement.chain_id,
            relation.statement.suite_binding_digest,
            &mut relation.outputs[index],
            &relation.anchor.output_recipients[index],
            encapsulation_seeds[index],
            nonces[index],
        )
        .map_err(|error| format!("output {index}: {error}"))?;
        witness.output_encapsulation_seeds[index] = encapsulation_seeds[index];
        witness.output_capsule_contexts[index] = capsule_context;
    }
    Ok(())
}

/// Seals the capsule of one output to its recipient's ML-KEM-768 key, writes it into the output and
/// returns the capsule context, which the circuit recomputes.
pub(crate) fn seal_output(
    chain_id: [u8; SHA384_DIGEST_BYTES],
    suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    output: &mut FullRelationOutputWitness,
    recipient: &RecipientMembershipWitness,
    encapsulation_seed: [u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
    nonce: [u8; TSP2_CAPSULE_NONCE_BYTES],
) -> Result<[u8; SHA384_DIGEST_BYTES], &'static str> {
    let public_key = mlkem768::MlKem768PublicKey::from(&recipient.ml_kem768_public_key);
    if !mlkem768::validate_public_key(&public_key) {
        return Err("the recipient's key is not a valid ML-KEM-768 key");
    }
    let (kem_ciphertext, secret) = mlkem768::encapsulate(&public_key, encapsulation_seed);
    let kem_bytes: [u8; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = kem_ciphertext.into();
    let note_commitment = output_note_commitment_reference(chain_id, suite_binding_digest, *output);
    let capsule_context = capsule_context_reference(
        &chain_id,
        &suite_binding_digest,
        &note_commitment,
        &kem_bytes,
        &nonce,
    );
    let key = capsule_aead_key_reference(&secret, &capsule_context);
    let aad = capsule_aad_reference(&capsule_context);
    let opening = note_opening(&chain_id, output);
    let sealed = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &opening,
                aad: &aad,
            },
        )
        .map_err(|_| "the opening does not seal")?;
    let mut capsule = [0; TSP2_CAPSULE_BYTES];
    capsule[..2].copy_from_slice(&TSP2_CAPSULE_VERSION.to_be_bytes());
    capsule[2..4].copy_from_slice(&TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    capsule[TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET]
        .copy_from_slice(&suite_binding_digest);
    capsule[TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET..TSP2_CAPSULE_NONCE_OFFSET]
        .copy_from_slice(&kem_bytes);
    capsule[TSP2_CAPSULE_NONCE_OFFSET..TSP2_CAPSULE_SEALED_OPENING_OFFSET].copy_from_slice(&nonce);
    capsule[TSP2_CAPSULE_SEALED_OPENING_OFFSET..].copy_from_slice(&sealed);
    output.capsule_bytes = capsule;
    Ok(capsule_context)
}

pub(crate) fn value_limbs(value: u128) -> [u16; LIMBS] {
    std::array::from_fn(|limb| (value >> (16 * limb)) as u16)
}

/// The remainder over the note floor and its borrows, limb by limb.
pub(crate) fn floor_witness(
    value: [u16; LIMBS],
    minimum: [u16; LIMBS],
) -> Result<([u16; LIMBS], [u16; LIMBS]), String> {
    let (mut remainder, mut borrows, mut borrow_in) = ([0; LIMBS], [0; LIMBS], 0_i64);
    for limb in 0..LIMBS {
        let difference = i64::from(value[limb]) - i64::from(minimum[limb]) - borrow_in;
        borrow_in = i64::from(difference < 0);
        remainder[limb] = (difference + borrow_in * 65_536) as u16;
        borrows[limb] = borrow_in as u16;
    }
    if borrow_in != 0 {
        return Err("an output is below the schedule's note floor".into());
    }
    Ok((remainder, borrows))
}

/// The carry codes of `sources = outputs + fee`, limb by limb.
pub(crate) fn balance_carry_codes(relation: &FullRelationWitness) -> Result<[u16; LIMBS], String> {
    crate::balance::balance_carry_codes(
        relation.sources.map(|source| source.value_atoms),
        relation.outputs.map(|output| output.value_atoms),
        relation.fee,
    )
}

fn source_witness(source: SourceSpendWitness) -> FullRelationSourceWitness {
    FullRelationSourceWitness {
        membership: source.membership,
        creation_chain_id: source.creation_chain_id,
        creation_suite_binding_digest: source.creation_suite_binding_digest,
        note_id: source.note_id,
        value_atoms: source.value_atoms,
        recipient_record_digest: source.recipient_record_digest,
        owner_authorization_commitment: source.owner_authorization_commitment,
        note_blinding: source.note_blinding,
        owner_authorization_secret: source.owner_authorization_secret,
        owner_spend_lock: source.owner_spend_lock,
        ml_kem768_public_key: source.ml_kem768_public_key,
        creation_admission_anchor_height: source.creation_admission_anchor_height,
        creation_admission_anchor_digest: source.creation_admission_anchor_digest,
    }
}

/// The witness and public boundary of the transfer `input` describes. `random` fills the internal link
/// and continuation blindings; they never leave the proof.
pub(crate) fn witness_from_input(
    input: &Value,
    random: &mut dyn FnMut(&mut [u8]),
) -> Result<
    (
        SegmentedFullRelationWitness,
        FullRelationDirectPublicBoundary,
    ),
    String,
> {
    if field(input, "format")?.as_str() != Some(PROVER_INPUT_FORMAT) {
        return Err(format!("the prover reads {PROVER_INPUT_FORMAT} only"));
    }
    let mut link = [[0_u8; 32]; 4];
    link.iter_mut().for_each(|blinding| random(blinding));
    let Sources {
        sources: opened,
        mut anchor,
        chain_id,
        private_state_root,
    } = sources::<2>(input, [link[0], link[1]], [link[2], link[3]])?;
    let transfer = field(input, "transfer")?;

    let mut output_links = [[0_u8; 32]; 2];
    output_links
        .iter_mut()
        .for_each(|blinding| random(blinding));

    let resource_schedule = FullRelationResourceScheduleWitness {
        canonical_bytes: hex(field(transfer, "resource_schedule")?, "resource_schedule")?,
    };
    let schedule_digest = resource_schedule_digest_reference(resource_schedule);
    if schedule_digest
        != hex::<SHA384_DIGEST_BYTES>(
            field(transfer, "resource_schedule_digest")?,
            "resource_schedule_digest",
        )?
    {
        return Err("the resource schedule does not have the stated digest".into());
    }
    let anchor_fields = field(transfer, "anchor")?;
    let statement = FullRelationStatementContext {
        chain_id,
        suite_binding_digest: hex(
            field(transfer, "suite_binding_digest")?,
            "suite_binding_digest",
        )?,
        protocol_version: u16::try_from(
            field(transfer, "protocol_version")?
                .as_u64()
                .ok_or("protocol_version")?,
        )
        .map_err(|_| "protocol_version")?,
        rules_hash: hex(field(transfer, "rules_hash")?, "rules_hash")?,
        resource_schedule_digest: schedule_digest,
        valid_from_height: field(transfer, "valid_from_height")?
            .as_u64()
            .ok_or("valid_from_height")?,
        valid_until_height: field(transfer, "valid_until_height")?
            .as_u64()
            .ok_or("valid_until_height")?,
        intent_nonce: hex(field(transfer, "intent_nonce")?, "intent_nonce")?,
        historic_anchor: FullRelationHistoricAnchor {
            height: field(anchor_fields, "height")?
                .as_u64()
                .ok_or("anchor height")?,
            cut_id: hex(field(anchor_fields, "cut_id")?, "anchor cut_id")?,
            state_root: hex(field(anchor_fields, "state_root")?, "anchor state_root")?,
            private_state_root,
        },
    };
    let fee = value_limbs(decimal(field(transfer, "fee_atoms")?, "fee_atoms")?);
    let minimum = resource_schedule.minimum_note_value_atoms();
    let outputs_input = field(transfer, "outputs")?
        .as_array()
        .ok_or("outputs is not a list")?;
    if outputs_input.len() != 2 {
        return Err("a private transfer creates exactly two notes".into());
    }
    for (index, output) in outputs_input.iter().enumerate() {
        anchor.output_recipients[index] = crate::prover::input::recipient(
            field(output, "recipient_membership")?,
            "recipient_membership",
        )?;
    }
    let mut outputs = [FullRelationOutputWitness {
        note_id: [0; SHA384_DIGEST_BYTES],
        value_atoms: [0; LIMBS],
        recipient_record_digest: [0; SHA384_DIGEST_BYTES],
        owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
        note_blinding: [0; 32],
        capsule_bytes: [0; TSP2_CAPSULE_BYTES],
        floor_remainder: [0; LIMBS],
        floor_borrow_bits: [0; LIMBS],
    }; 2];
    for (index, output) in outputs.iter_mut().enumerate() {
        let recipient = anchor.output_recipients[index];
        output.value_atoms = value_limbs(decimal(
            field(&outputs_input[index], "value_atoms")?,
            "value_atoms",
        )?);
        (output.floor_remainder, output.floor_borrow_bits) =
            floor_witness(output.value_atoms, minimum)?;
        output.note_blinding = hex(
            field(&outputs_input[index], "note_blinding")?,
            "note_blinding",
        )?;
        output.recipient_record_digest = recipient_record_digest_reference(&recipient);
        output.owner_authorization_commitment = recipient.owner_authorization_commitment;
    }
    let mut witness = SegmentedFullRelationWitness {
        relation: FullRelationWitness {
            sources: opened.map(source_witness),
            statement,
            resource_schedule,
            outputs,
            anchor,
            fee,
            carry_codes: [crate::balance::BALANCE_CARRY_ZERO; LIMBS],
        },
        note_input_link_blindings: [link[0], link[1]],
        recipient_input_link_blindings: [link[2], link[3]],
        output_recipient_input_link_blindings: output_links,
        output_recipient_continuation_blindings: [[[0; 32]; 8]; 2],
        output_encapsulation_seeds: [[0; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
        output_capsule_contexts: [[0; SHA384_DIGEST_BYTES]; 2],
    };
    witness
        .output_recipient_continuation_blindings
        .iter_mut()
        .flatten()
        .for_each(|blinding| random(blinding));
    witness.relation.carry_codes = balance_carry_codes(&witness.relation)?;

    let nullifiers = public_inputs_reference(witness.relation).ordered_nullifiers;
    let intent = transfer_intent_reference(
        witness.relation.statement,
        value_bytes(witness.relation.fee),
        nullifiers,
    );
    for (index, output_input) in outputs_input.iter().enumerate().take(2) {
        let note_id = output_note_id_reference(intent, index as u8);
        if note_id != hex::<SHA384_DIGEST_BYTES>(field(output_input, "note_id")?, "note_id")? {
            return Err(format!(
                "output {index} has another note id than the input states"
            ));
        }
        witness.relation.outputs[index].note_id = note_id;
    }
    let mut seeds = [[0; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2];
    let mut nonces = [[0; TSP2_CAPSULE_NONCE_BYTES]; 2];
    for index in 0..2 {
        seeds[index] = hex(
            field(&outputs_input[index], "encapsulation_seed")?,
            "encapsulation_seed",
        )?;
        nonces[index] = hex(field(&outputs_input[index], "nonce")?, "nonce")?;
    }
    seal_outputs(&mut witness, seeds, nonces)?;
    for (index, output_input) in outputs_input.iter().enumerate().take(2) {
        let capsule: [u8; TSP2_CAPSULE_BYTES] = hex(field(output_input, "capsule")?, "capsule")?;
        if witness.relation.outputs[index].capsule_bytes != capsule {
            return Err(format!(
                "output {index} does not seal to the capsule the input states"
            ));
        }
        let output = witness.relation.outputs[index];
        let suite = witness.relation.statement.suite_binding_digest;
        let commitment = output_note_commitment_reference(chain_id, suite, output);
        let capsule_digest = output_capsule_digest_reference(chain_id, suite, commitment, output);
        require_output_digests(&outputs_input[index], index, commitment, capsule_digest)?;
    }
    let boundary = boundary_from_relation(witness.relation);
    let statement_hex: String = boundary
        .bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if field(transfer, "statement")?.as_str() != Some(statement_hex.as_str()) {
        return Err("the witness proves another statement than the input states".into());
    }
    if hex::<SHA384_DIGEST_BYTES>(field(transfer, "statement_digest")?, "statement_digest")?
        != *boundary.statement_digest()
    {
        return Err("the statement does not have the stated digest".into());
    }
    Ok((witness, boundary))
}
