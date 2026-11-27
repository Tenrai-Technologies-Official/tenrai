//! The transfer relation in one context: source leaf and index handles flow directly into the
//! path-root constraints.

use circuit_common::N_RESERVED;
use circuit_common::finalize::{add_zk_blinding, pad_context, pad_values_only_context};
#[cfg(test)]
use circuit_common::preprocessed::PersistentPreprocessedCircuit;
use circuit_verifier::circuit_claim::CircuitClaim;
use circuits::context::{
    Context, FinalizedContext, FinalizedValuesOnlyContext, ValuesOnlyContext,
    ValuesOnlyFinalizingContext, Var,
};
use circuits::ivalue::{IValue, NoValue};
use circuits::ops::{Guess, eq};
use sha2::{Digest, Sha384};
use stwo::core::fields::qm31::QM31;

use crate::capsule::witness::{TSP2_CAPSULE_BYTES, TSP2_NOTE_OPENING_BYTES};
#[cfg(test)]
use crate::cost_trace::Reporter as CostReporter;
#[cfg(test)]
use crate::cost_trace::{report_contiguous_gate_storage, report_padding};
use crate::hash::sha384::{
    Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
    digest_bytes_to_claim, private_bytes, private_u16_be,
};
use crate::hash::shake256::{DirectVerifierIdentity, decode_envelope, verify_direct_proof};
use crate::mlkem768::hash_frontend::ML_KEM768_ENCAPSULATION_SEED_BYTES;
use crate::proof_profile::{
    GenericCircuitBlindingSeed, GenericCircuitBlindingSeedError, Tsp2ProofProfileV1,
};
use crate::relation::anchor::RecipientMembershipWitness;
use crate::relation::full::{
    ConstrainedOutput, ConstrainedStatement, FullRelationSourceWitness, FullRelationWitness,
    TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION, canonical_statement_bytes, constrain_anchor_from_roots,
    constrain_output_into, constrain_resource_schedule_into, constrain_transfer_intent_from_parts,
    output_capsule_digest_reference, output_note_commitment_reference, public_inputs_reference,
    require_bytes_distinct, require_bytes_strictly_ascending, require_equal_bytes,
    require_u64_distinct,
};
use crate::relation::grammar::full_relation_grammar_fingerprint;
use crate::relation::merkle_segment_leaf::{
    MerkleChainInput, MerkleSegmentContinuationBlindings, MerkleSegmentTree,
    constrain_merkle_chains_four_from_initial,
};
use crate::relation::output_recipient_capsule::{
    ConstrainedOutputRecipientCapsule, constrain_output_recipient_capsule,
};
use crate::relation::public_boundary::{
    FullRelationDirectPublicBoundary, FullRelationDirectPublicBoundaryFields,
    FullRelationDirectPublicHistoricAnchor, constrain_full_relation_direct_public_boundary_into,
};
use crate::relation::source_leaf::{SourceSpendWitness, constrain_source_spend_core_into};
use crate::{
    balance::BLINDING_ROWS, balance::LIMBS, balance::Tsp2StatementDigestBinding,
    balance::build_balance_constraints,
};

mod constraints;
pub(crate) use constraints::*;

const SEGMENTED_FULL_RELATION_SHARED_K_DOMAIN: &[u8] = b"TRAI_TSP2_SEGMENTED_FULL_RELATION_K_V1";
const FULL_RELATION_STATIC_PREPROCESSING_CACHE_DOMAIN: &[u8] =
    b"TRAI_TSP2_FULL_RELATION_STATIC_PREPROCESSING_CACHE";
// Arithmetic changes invalidate cached gate topology without changing the relation or wire format.
const FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION: u16 = 4;
#[cfg(test)]
const HISTORICAL_V2_STATIC_PREPROCESSING_CACHE_DOMAIN: &[u8] =
    b"TRAI_TSP2_FULL_RELATION_STATIC_PREPROCESSING_CACHE_V2";

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MeasuredStaticPreprocessingIdentity {
    cache_revision: u16,
    content_digest: [u8; SHA384_DIGEST_BYTES],
    n_vars: usize,
    columns: usize,
    trace_log_size: u32,
}

// Regression identity for reopening the V2 preprocessing cache.
#[cfg(test)]
const LAST_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY: MeasuredStaticPreprocessingIdentity =
    MeasuredStaticPreprocessingIdentity {
        cache_revision: 2,
        content_digest: [
            0x59, 0xde, 0xd1, 0x2d, 0x84, 0x36, 0x05, 0x19, 0x86, 0x25, 0x4a, 0x25, 0x14, 0x50,
            0x36, 0x7b, 0xe0, 0xff, 0x92, 0x3a, 0x2a, 0x7c, 0x0c, 0x6a, 0xb8, 0x14, 0xc6, 0xe5,
            0xaf, 0x8b, 0x6c, 0x23, 0x45, 0x8b, 0x1f, 0xb1, 0x92, 0x9b, 0x92, 0x28, 0x45, 0xc9,
            0x34, 0x32, 0x12, 0x5f, 0x36, 0x0e,
        ],
        n_vars: 268_425_760,
        columns: 45,
        trace_log_size: 28,
    };

#[cfg(test)]
static CURRENT_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY: Option<
    MeasuredStaticPreprocessingIdentity,
> = Some(MeasuredStaticPreprocessingIdentity {
    cache_revision: 4,
    content_digest: [
        0x64, 0xb8, 0x3a, 0x9d, 0xce, 0x1f, 0xb1, 0x30, 0xe1, 0x55, 0xb0, 0xcb, 0x96, 0xee, 0x24,
        0x50, 0x9e, 0xba, 0x07, 0xad, 0x1a, 0x25, 0x90, 0x46, 0x7c, 0x9e, 0x23, 0x8a, 0xa3, 0x29,
        0xc3, 0xc5, 0xcf, 0xcf, 0x55, 0xf7, 0x25, 0x6d, 0xe6, 0x90, 0xd3, 0x1e, 0xa0, 0xfd, 0xf9,
        0x47, 0x29, 0x12,
    ],
    n_vars: 85_973_408,
    columns: 45,
    trace_log_size: 26,
});

/// Returns the public, versioned selection binding for an immutable full
/// relation preprocessing cache. A cache written for a different relation
/// grammar, profile, arity, or blinding/resource configuration is rejected
/// before its public columns are loaded.
pub(crate) fn full_relation_static_preprocessing_cache_binding() -> [u8; SHA384_DIGEST_BYTES] {
    full_relation_static_preprocessing_cache_binding_for_revision(
        FULL_RELATION_STATIC_PREPROCESSING_CACHE_DOMAIN,
        FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION,
    )
}

fn full_relation_static_preprocessing_cache_binding_for_revision(
    domain: &[u8],
    version: u16,
) -> [u8; SHA384_DIGEST_BYTES] {
    let profile = Tsp2ProofProfileV1::generic();
    let mut hasher = Sha384::new();
    hasher.update(domain);
    hasher.update(version.to_be_bytes());
    hasher.update(profile.fingerprint());
    hasher.update(full_relation_grammar_fingerprint());
    hasher.update(TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes());
    hasher.update((2_u16).to_be_bytes());
    hasher.update((N_RESERVED as u64).to_be_bytes());
    hasher.update((BLINDING_ROWS as u64).to_be_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
fn historical_v2_full_static_preprocessing_cache_binding() -> [u8; SHA384_DIGEST_BYTES] {
    full_relation_static_preprocessing_cache_binding_for_revision(
        HISTORICAL_V2_STATIC_PREPROCESSING_CACHE_DOMAIN,
        2,
    )
}

/// All continuation-link blinds are private witness material. Deterministic
/// values appear only in the fixture below; a real prover must
/// generate independent unpredictable values per source, tree and edge.
#[derive(Clone, Copy)]
pub(crate) struct SegmentedFullRelationWitness {
    pub(crate) relation: FullRelationWitness,
    pub(crate) note_input_link_blindings: [[u8; 32]; 2],
    pub(crate) recipient_input_link_blindings: [[u8; 32]; 2],
    pub(crate) output_recipient_input_link_blindings: [[u8; 32]; 2],
    pub(crate) output_recipient_continuation_blindings: [MerkleSegmentContinuationBlindings; 2],
    /// Sender-local encapsulation message and capsule context. Context is
    /// independently recomputed and constrained within the capsule relation.
    pub(crate) output_encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
    pub(crate) output_capsule_contexts: [[u8; SHA384_DIGEST_BYTES]; 2],
}

/// The coherent two-recipient transfer of the core recovery vector: the notes, records and anchor the
/// tests of the other relations reuse.
#[cfg(test)]
pub(crate) fn transfer_fixture_for_test() -> SegmentedFullRelationWitness {
    tests::core_two_recipient_encrypted_fixture().0
}

fn continuation_blindings(seed: u8) -> MerkleSegmentContinuationBlindings {
    std::array::from_fn(|edge| {
        std::array::from_fn(|byte| {
            seed.wrapping_add((edge as u8).wrapping_mul(29))
                .wrapping_add((byte as u8).wrapping_mul(7))
        })
    })
}

fn source_from_full(
    source: FullRelationSourceWitness,
    recipient_membership: RecipientMembershipWitness,
    note_input_link_blinding: [u8; 32],
    recipient_input_link_blinding: [u8; 32],
) -> SourceSpendWitness {
    SourceSpendWitness {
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
        recipient_membership,
        note_segment_input_link_blinding: note_input_link_blinding,
        recipient_segment_input_link_blinding: recipient_input_link_blinding,
    }
}

pub(crate) fn source_witness(
    witness: SegmentedFullRelationWitness,
    index: usize,
) -> SourceSpendWitness {
    source_from_full(
        witness.relation.sources[index],
        witness.relation.anchor.source_recipients[index],
        witness.note_input_link_blindings[index],
        witness.recipient_input_link_blindings[index],
    )
}

fn value_bytes(value: [u16; LIMBS]) -> [u8; LIMBS * 2] {
    let mut bytes = [0; LIMBS * 2];
    for (offset, limb) in value.into_iter().rev().enumerate() {
        let start = offset * 2;
        bytes[start..start + 2].copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}

/// Converts one coherent full-relation fixture to the one typed public
/// statement boundary consumed by this composition. It exists solely for
/// tests; a real verifier must construct this boundary from
/// authenticated envelope/state data before invoking a proof backend.
fn boundary_from_relation(relation: FullRelationWitness) -> FullRelationDirectPublicBoundary {
    FullRelationDirectPublicBoundary::from_verifier_fields(boundary_fields_from_relation(relation))
        .expect("the coherent qualification fixture has one valid typed boundary")
}

fn boundary_fields_from_relation(
    relation: FullRelationWitness,
) -> FullRelationDirectPublicBoundaryFields {
    let public = public_inputs_reference(relation);
    let output_note_commitments = relation.outputs.map(|output| {
        output_note_commitment_reference(
            relation.statement.chain_id,
            relation.statement.suite_binding_digest,
            output,
        )
    });
    let output_capsule_digests = std::array::from_fn(|index| {
        output_capsule_digest_reference(
            relation.statement.chain_id,
            relation.statement.suite_binding_digest,
            output_note_commitments[index],
            relation.outputs[index],
        )
    });
    FullRelationDirectPublicBoundaryFields {
        expected_statement_digest: public.statement_digest,
        protocol_version: relation.statement.protocol_version,
        chain_id: relation.statement.chain_id,
        rules_hash: relation.statement.rules_hash,
        suite_binding_digest: relation.statement.suite_binding_digest,
        resource_schedule_digest: relation.statement.resource_schedule_digest,
        valid_from_height: relation.statement.valid_from_height,
        valid_until_height: relation.statement.valid_until_height,
        fee_atoms_be: value_bytes(relation.fee),
        intent_nonce: relation.statement.intent_nonce,
        historic_anchor: FullRelationDirectPublicHistoricAnchor {
            height: relation.statement.historic_anchor.height,
            cut_id: relation.statement.historic_anchor.cut_id,
            state_root: relation.statement.historic_anchor.state_root,
            private_state_root: relation.statement.historic_anchor.private_state_root,
        },
        ordered_nullifiers: public.ordered_nullifiers,
        output_note_commitments,
        output_capsule_digests,
    }
}

fn require_initial_link_equal<Value: IValue>(
    context: &mut Context<Value>,
    first: &[Byte],
    second: &[Byte],
) {
    // The path helper aliases this handle. Its leaf and index
    // already bind the source to the root.
    // Keep the equality check explicit in case either variable
    // is allocated separately later.
    require_equal_bytes(context, first, second);
}

/// The private inputs of one output's capsule relation besides the output itself.
pub(crate) struct OutputCapsuleWitness<'a> {
    pub(crate) recipient: RecipientMembershipWitness,
    pub(crate) recipient_input_link_blinding: &'a [u8; 32],
    pub(crate) recipient_continuation_blindings: &'a MerkleSegmentContinuationBlindings,
    pub(crate) encapsulation_seed: &'a [u8; ML_KEM768_ENCAPSULATION_SEED_BYTES],
    pub(crate) capsule_context: &'a [u8; SHA384_DIGEST_BYTES],
}

/// Join the capsule to the existing output's circuit bytes. Its returned path must be
/// bound to the shared TSP-2 anchor by the caller.
fn constrain_output_capsule<Value: IValue>(
    context: &mut Context<Value>,
    output: &ConstrainedOutput,
    witness: &SegmentedFullRelationWitness,
    index: usize,
    chain_id: &[Byte],
    statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
) -> ConstrainedOutputRecipientCapsule {
    constrain_output_capsule_with(
        context,
        output,
        OutputCapsuleWitness {
            recipient: witness.relation.anchor.output_recipients[index],
            recipient_input_link_blinding: &witness.output_recipient_input_link_blindings[index],
            recipient_continuation_blindings: &witness.output_recipient_continuation_blindings
                [index],
            encapsulation_seed: &witness.output_encapsulation_seeds[index],
            capsule_context: &witness.output_capsule_contexts[index],
        },
        chain_id,
        statement_digest,
        shared_opaque_k,
    )
}

/// The capsule relation of one output, shared by every relation that creates notes.
pub(crate) fn constrain_output_capsule_with<Value: IValue>(
    context: &mut Context<Value>,
    output: &ConstrainedOutput,
    witness: OutputCapsuleWitness<'_>,
    chain_id: &[Byte],
    statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
) -> ConstrainedOutputRecipientCapsule {
    let chain_id: &[Byte; SHA384_DIGEST_BYTES] = chain_id
        .try_into()
        .expect("the public boundary has one fixed chain id");
    let capsule: &[Byte; TSP2_CAPSULE_BYTES] = output
        .capsule_bytes
        .as_slice()
        .try_into()
        .expect("the output has one fixed-width capsule");
    let opening: &[Byte; TSP2_NOTE_OPENING_BYTES] = output
        .opening_bytes
        .as_slice()
        .try_into()
        .expect("the output has one fixed-width opening");
    let note_commitment: &[Byte; SHA384_DIGEST_BYTES] = output
        .note_commitment
        .as_slice()
        .try_into()
        .expect("the output note commitment is fixed-width");
    let capsule_digest: &[Byte; SHA384_DIGEST_BYTES] = output
        .capsule_digest
        .as_slice()
        .try_into()
        .expect("the output capsule digest is fixed-width");
    let capsule_context: [Byte; SHA384_DIGEST_BYTES] =
        private_bytes(context, witness.capsule_context)
            .try_into()
            .expect("the capsule context is fixed-width");
    let encapsulation_seed: [Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES] =
        private_bytes(context, witness.encapsulation_seed)
            .try_into()
            .expect("the FIPS encapsulation message is fixed-width");

    constrain_output_recipient_capsule(
        context,
        chain_id,
        capsule,
        opening,
        note_commitment,
        capsule_digest,
        &capsule_context,
        witness.recipient,
        statement_digest,
        shared_opaque_k,
        witness.recipient_input_link_blinding,
        witness.recipient_continuation_blindings,
        &encapsulation_seed,
    )
}

mod witness;
pub(crate) use witness::{floor_witness, seal_output, value_limbs, witness_from_input};

#[cfg(test)]
mod tests;
