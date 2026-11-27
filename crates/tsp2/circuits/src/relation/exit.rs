//! EXIT applies the TRANSFER spend constraints to one or two notes.
//! The statement binds the transparent amount and lock. The node creates the output.

use circuits::{
    context::{Context, FinalizedContext, Var},
    ivalue::{IValue, NoValue},
    ops::{Guess, eq},
};
use stwo::core::fields::qm31::QM31;

use crate::balance::{LIMBS, Tsp2StatementDigestBinding, build_balance_constraints};
use crate::hash::sha384::{
    Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
    digest_bytes_to_claim, private_u16_be, require_boolean_bytes,
};
use crate::native::gates::{GateProgram, lower};
use crate::prover::class_statement::{
    AMOUNT, EXIT_STATEMENT_DOMAIN, ExitStatement, SOURCE_COUNT, constrain_class_statement,
    require_same, value_limbs, zero_limbs,
};
use crate::relation::anchor::AnchorWitness;
use crate::relation::full::{
    constrain_anchor_from_roots, require_bytes_distinct, require_bytes_strictly_ascending,
    require_equal_bytes, require_u64_distinct,
};
use crate::relation::merkle_limbs::{MerkleGadget, constrain_limb_merkle_path, with_merkle_gadget};
use crate::relation::merkle_segment_leaf::MerkleSegmentTree;
use crate::relation::source_leaf::{SourceSpendWitness, constrain_source_spend_core_into};
use circuit_common::N_RESERVED;

const EXIT_RELATION_K_DOMAIN: &[u8] = b"TRAI_TSP2_EXIT_RELATION_K_V1";

/// The private inputs of an EXIT from `SOURCES` notes.
#[derive(Clone, Copy)]
pub(crate) struct ExitWitness<const SOURCES: usize> {
    pub(crate) statement: ExitStatement<SOURCES>,
    pub(crate) sources: [SourceSpendWitness; SOURCES],
    /// The state below the anchor's TSP-2 root.
    pub(crate) anchor: AnchorWitness,
    pub(crate) carry_codes: [u16; LIMBS],
}

/// One membership path, as the four-path gadget of the transfer carries it with limbs.
fn membership_path<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    leaf_index: &[Byte],
    leaf: &[Byte],
    initial_link: &[Byte],
    siblings: &[[u8; SHA384_DIGEST_BYTES]; 64],
) -> Vec<Byte> {
    for bytes in [leaf_index, leaf, initial_link] {
        require_boolean_bytes(context, bytes);
    }
    constrain_limb_merkle_path(context, tree, leaf_index, leaf, siblings)
}

/// Emits the EXIT relation; the claim it returns is the statement digest.
pub(crate) fn constrain_exit_relation<Value: IValue, const SOURCES: usize>(
    context: &mut Context<Value>,
    witness: &ExitWitness<SOURCES>,
) -> [Var; N_RESERVED] {
    let statement = constrain_class_statement(
        context,
        &witness.statement.bytes(),
        EXIT_STATEMENT_DOMAIN,
        SOURCE_COUNT,
        SOURCES,
    );
    let zero_value = constant_bytes(context, &[0; 2 * LIMBS]);
    require_bytes_distinct(context, statement.value(AMOUNT), &zero_value);
    let amount = value_limbs(context, statement.value(AMOUNT));
    for source in 1..SOURCES {
        require_bytes_strictly_ascending(
            context,
            statement.nullifier(source - 1),
            statement.nullifier(source),
        );
    }
    let shared_opaque_k =
        constrained_domain_hash_bytes(context, EXIT_RELATION_K_DOMAIN, &[&statement.digest]);

    let mut cores = Vec::with_capacity(SOURCES);
    for (index, source) in witness.sources.iter().enumerate() {
        let core =
            constrain_source_spend_core_into(context, *source, &statement.digest, &shared_opaque_k);
        require_equal_bytes(context, &core.creation_chain_id, statement.chain_id());
        require_equal_bytes(context, &core.nullifier, statement.nullifier(index));
        cores.push(core);
    }
    for (first, second) in cores.iter().zip(cores.iter().skip(1)) {
        require_u64_distinct(context, &first.note_leaf_index, &second.note_leaf_index);
    }

    let (mut note_root, mut recipient_root) = (None, None);
    for (core, source) in cores.iter().zip(&witness.sources) {
        let note = membership_path(
            context,
            MerkleSegmentTree::Note,
            &core.note_leaf_index,
            &core.note_leaf,
            &core.note_segment_input_link,
            &source.membership.siblings,
        );
        require_same(context, &mut note_root, note);
        let record = membership_path(
            context,
            MerkleSegmentTree::RecipientRecordLog,
            &core.recipient_record_index,
            &core.recipient_record_leaf,
            &core.recipient_segment_input_link,
            &source.recipient_membership.siblings,
        );
        require_same(context, &mut recipient_root, record);
    }

    let zero = zero_limbs(context);
    let inputs = [
        cores[0].input_limbs,
        cores.get(1).map_or(zero, |core| core.input_limbs),
    ];
    let carry_codes = witness
        .carry_codes
        .map(|code| private_u16_be(context, code).0);
    build_balance_constraints(context, inputs, [amount, zero], statement.fee, carry_codes);

    let note_indices: Vec<&[Byte]> = cores.iter().map(|core| &core.note_leaf_index[..]).collect();
    let record_indices: Vec<&[Byte]> = cores
        .iter()
        .map(|core| &core.recipient_record_index[..])
        .collect();
    constrain_anchor_from_roots(
        context,
        witness.anchor,
        &note_root.expect("an EXIT spends a note"),
        &note_indices,
        &recipient_root.expect("an EXIT spends a note"),
        &record_indices,
        statement.anchor_private_state_root(),
    );
    digest_bytes_to_claim(context, &statement.digest)
}

/// The assignment of an EXIT, its public outputs bound to its statement digest.
pub(crate) fn exit_assignment<const SOURCES: usize>(
    witness: &ExitWitness<SOURCES>,
) -> FinalizedContext<QM31> {
    with_merkle_gadget(MerkleGadget::Limbs, || {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let claim = constrain_exit_relation(&mut context, witness);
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

/// The circuit of an EXIT from `SOURCES` notes from the code alone: no value enters it.
pub(crate) fn exit_topology<const SOURCES: usize>() -> GateProgram {
    let witness = ExitWitness::<SOURCES> {
        statement: ExitStatement {
            context: crate::prover::class_statement::zero_context(),
            fee: [0; LIMBS],
            amount: [0; LIMBS],
            destination: [0; crate::prover::class_statement::DESTINATION_LOCK_BYTES],
            nullifiers: [[0; SHA384_DIGEST_BYTES]; SOURCES],
        },
        sources: [SourceSpendWitness::topology_fixture(); SOURCES],
        anchor: AnchorWitness::zero(),
        carry_codes: [0; LIMBS],
    };
    with_merkle_gadget(MerkleGadget::Limbs, || {
        let mut context = Context::<NoValue>::new(N_RESERVED);
        let claim = constrain_exit_relation(&mut context, &witness);
        let public = [NoValue; N_RESERVED].guess(&mut context);
        for (derived, expected) in claim.into_iter().zip(public.iter().copied()) {
            eq(&mut context, derived, expected);
        }
        context.set_outputs(&public);
        lower(&context.finalize(false)).expect("the EXIT circuit lowers")
    })
}
