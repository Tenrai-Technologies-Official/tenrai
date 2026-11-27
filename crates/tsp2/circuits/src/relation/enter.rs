//! ENTER applies the TRANSFER output constraints to one or two notes.
//! The proof balances against the entered amount and binds the funding digest.
//! The node verifies the transparent inputs, signatures and amount.

use circuits::{
    context::{Context, FinalizedContext, Var},
    ivalue::{IValue, NoValue},
    ops::{Guess, eq},
};
use stwo::core::fields::qm31::QM31;

use crate::balance::{LIMBS, Tsp2StatementDigestBinding, build_balance_constraints};
use crate::hash::sha384::{
    Byte, SHA384_DIGEST_BYTES, constrained_domain_hash_bytes, digest_bytes_to_claim, private_bytes,
    private_u16_be,
};
use crate::mlkem768::hash_frontend::ML_KEM768_ENCAPSULATION_SEED_BYTES;
use crate::native::gates::{GateProgram, lower};
use crate::prover::class_statement::{
    ENTER_STATEMENT_DOMAIN, ENTERED, EnterStatement, OUTPUT_COUNT, constrain_class_statement,
    constrain_enter_intent, require_same, value_limbs, zero_limbs,
};
use crate::relation::anchor::{AnchorWitness, RecipientMembershipWitness};
use crate::relation::full::{
    FullRelationOutputWitness, FullRelationResourceScheduleWitness, constrain_anchor_from_roots,
    constrain_output_into, constrain_resource_schedule_into, require_bytes_distinct,
    require_equal_bytes,
};
use crate::relation::merkle_limbs::{MerkleGadget, with_merkle_gadget};
use crate::relation::merkle_segment_leaf::MerkleSegmentContinuationBlindings;
use crate::relation::segmented::{OutputCapsuleWitness, constrain_output_capsule_with};
use circuit_common::N_RESERVED;

const ENTER_RELATION_K_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_RELATION_K_V1";

/// The private inputs of an ENTER with `OUTPUTS` notes.
#[derive(Clone, Copy)]
pub(crate) struct EnterWitness<const OUTPUTS: usize> {
    pub(crate) statement: EnterStatement<OUTPUTS>,
    pub(crate) resource_schedule: FullRelationResourceScheduleWitness,
    /// The state below the anchor's TSP-2 root. No note is spent, so the note tree root is part of it.
    pub(crate) anchor: AnchorWitness,
    pub(crate) note_tree_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) outputs: [FullRelationOutputWitness; OUTPUTS],
    pub(crate) recipients: [RecipientMembershipWitness; OUTPUTS],
    pub(crate) recipient_input_link_blindings: [[u8; 32]; OUTPUTS],
    pub(crate) recipient_continuation_blindings: [MerkleSegmentContinuationBlindings; OUTPUTS],
    pub(crate) encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; OUTPUTS],
    pub(crate) capsule_contexts: [[u8; SHA384_DIGEST_BYTES]; OUTPUTS],
    pub(crate) carry_codes: [u16; LIMBS],
}

/// Emits the ENTER relation; the claim it returns is the statement digest.
pub(crate) fn constrain_enter_relation<Value: IValue, const OUTPUTS: usize>(
    context: &mut Context<Value>,
    witness: &EnterWitness<OUTPUTS>,
) -> [Var; N_RESERVED] {
    let statement = constrain_class_statement(
        context,
        &witness.statement.bytes(),
        ENTER_STATEMENT_DOMAIN,
        OUTPUT_COUNT,
        OUTPUTS,
    );
    let shared_opaque_k =
        constrained_domain_hash_bytes(context, ENTER_RELATION_K_DOMAIN, &[&statement.digest]);
    let entered = value_limbs(context, statement.value(ENTERED));
    let intent = constrain_enter_intent(context, &statement);
    let minimum = constrain_resource_schedule_into(
        context,
        witness.resource_schedule,
        statement.resource_schedule_digest(),
    );
    let chain_id = statement.chain_id().to_vec();
    let suite_binding = statement.suite_binding_digest().to_vec();

    let mut values = Vec::with_capacity(OUTPUTS);
    let mut created: Vec<[Vec<Byte>; 2]> = Vec::with_capacity(OUTPUTS);
    let mut record_indices = Vec::with_capacity(OUTPUTS);
    let mut recipient_root = None;
    for index in 0..OUTPUTS {
        let output = constrain_output_into(
            context,
            witness.outputs[index],
            u8::try_from(index).expect("one or two outputs"),
            &chain_id,
            &suite_binding,
            &intent,
            &minimum,
        );
        require_equal_bytes(
            context,
            &output.note_commitment,
            statement.note_commitment(index),
        );
        require_equal_bytes(
            context,
            &output.capsule_digest,
            statement.capsule_digest(index),
        );
        let recipient = constrain_output_capsule_with(
            context,
            &output,
            OutputCapsuleWitness {
                recipient: witness.recipients[index],
                recipient_input_link_blinding: &witness.recipient_input_link_blindings[index],
                recipient_continuation_blindings: &witness.recipient_continuation_blindings[index],
                encapsulation_seed: &witness.encapsulation_seeds[index],
                capsule_context: &witness.capsule_contexts[index],
            },
            &chain_id,
            &statement.digest,
            &shared_opaque_k,
        )
        .recipient_membership;
        require_same(context, &mut recipient_root, recipient.membership_path.root);
        record_indices.push(recipient.record_index);
        values.push(output.value_limbs);
        created.push([output.note_commitment, output.capsule_digest]);
    }
    for (first, second) in created.iter().zip(created.iter().skip(1)) {
        require_bytes_distinct(context, &first[0], &second[0]);
        require_bytes_distinct(context, &first[1], &second[1]);
    }

    let zero = zero_limbs(context);
    let outputs = [values[0], values.get(1).copied().unwrap_or(zero)];
    let carry_codes = witness
        .carry_codes
        .map(|code| private_u16_be(context, code).0);
    build_balance_constraints(
        context,
        [entered, zero],
        outputs,
        statement.fee,
        carry_codes,
    );

    let note_tree_root = private_bytes(context, &witness.note_tree_root);
    let record_indices: Vec<&[Byte]> = record_indices.iter().map(Vec::as_slice).collect();
    constrain_anchor_from_roots(
        context,
        witness.anchor,
        &note_tree_root,
        &[],
        &recipient_root.expect("an ENTER creates a note"),
        &record_indices,
        statement.anchor_private_state_root(),
    );
    digest_bytes_to_claim(context, &statement.digest)
}

/// The assignment of an ENTER, its public outputs bound to its statement digest.
pub(crate) fn enter_assignment<const OUTPUTS: usize>(
    witness: &EnterWitness<OUTPUTS>,
) -> FinalizedContext<QM31> {
    with_merkle_gadget(MerkleGadget::Limbs, || {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let claim = constrain_enter_relation(&mut context, witness);
        let public = Tsp2StatementDigestBinding::from_sha384_digest(witness.statement.digest())
            .words()
            .guess(&mut context);
        for (derived, expected) in claim.into_iter().zip(public.iter().copied()) {
            eq(&mut context, derived, expected);
        }
        context.set_outputs(&public);
        context.finalize(false)
    })
}

/// The circuit of an ENTER with `OUTPUTS` notes from the code alone: no value enters it.
pub(crate) fn enter_topology<const OUTPUTS: usize>() -> GateProgram {
    let witness = EnterWitness::<OUTPUTS>::shape();
    with_merkle_gadget(MerkleGadget::Limbs, || {
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let claim = constrain_enter_relation(&mut context, &witness);
        let public = [NoValue; N_RESERVED].guess(&mut context);
        for (derived, expected) in claim.into_iter().zip(public.iter().copied()) {
            eq(&mut context, derived, expected);
        }
        context.set_outputs(&public);
        lower(&context.finalize(false)).expect("the ENTER circuit lowers")
    })
}

impl<const OUTPUTS: usize> EnterWitness<OUTPUTS> {
    /// Zeros everywhere: the circuit's shape does not depend on any value.
    fn shape() -> Self {
        let output = FullRelationOutputWitness {
            note_id: [0; SHA384_DIGEST_BYTES],
            value_atoms: [0; LIMBS],
            recipient_record_digest: [0; SHA384_DIGEST_BYTES],
            owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
            note_blinding: [0; 32],
            capsule_bytes: [0; crate::capsule::witness::TSP2_CAPSULE_BYTES],
            floor_remainder: [0; LIMBS],
            floor_borrow_bits: [0; LIMBS],
        };
        Self {
            statement: EnterStatement {
                context: crate::prover::class_statement::zero_context(),
                fee: [0; LIMBS],
                entered: [0; LIMBS],
                inputs_digest: [0; SHA384_DIGEST_BYTES],
                outputs: [[[0; SHA384_DIGEST_BYTES]; 2]; OUTPUTS],
            },
            resource_schedule: FullRelationResourceScheduleWitness {
                canonical_bytes: [0; crate::relation::full::TSP2_RESOURCE_SCHEDULE_BYTES],
            },
            anchor: AnchorWitness::zero(),
            note_tree_root: [0; SHA384_DIGEST_BYTES],
            outputs: [output; OUTPUTS],
            recipients: [RecipientMembershipWitness::zero(); OUTPUTS],
            recipient_input_link_blindings: [[0; 32]; OUTPUTS],
            recipient_continuation_blindings: [[[0; 32]; 8]; OUTPUTS],
            encapsulation_seeds: [[0; ML_KEM768_ENCAPSULATION_SEED_BYTES]; OUTPUTS],
            capsule_contexts: [[0; SHA384_DIGEST_BYTES]; OUTPUTS],
            carry_codes: [0; LIMBS],
        }
    }
}
