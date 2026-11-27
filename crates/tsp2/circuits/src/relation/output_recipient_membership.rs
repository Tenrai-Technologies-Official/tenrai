//! Recipient-record membership of one constrained output opening. It rebuilds the record, its keyed
//! digest and its log leaf from the opening's handles and passes the leaf to the eight-by-eight
//! membership relation. The root stays private.

use circuits::{context::Context, ivalue::IValue, ops::eq};

#[cfg(test)]
use crate::cost_trace::Reporter as GateCostReporter;

use crate::{
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes, private_bytes,
        require_boolean_bytes,
    },
    relation::anchor::{
        ML_KEM768_PUBLIC_KEY_BYTES, OWNER_SPEND_LOCK_BYTES, RECIPIENT_RECORD_BYTES,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN, RECIPIENT_REGISTRY_KEY_DOMAIN,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN, RecipientMembershipWitness,
    },
    relation::merkle_segment_leaf::{
        ConstrainedMerkleSegmentChain, MerkleSegmentContinuationBlindings, MerkleSegmentTree,
        constrain_initial_segment_link, constrain_merkle_segment_chain_from_initial,
    },
    relation::output_note_opening::ConstrainedOutputNoteOpening,
};

// The record and log-leaf encodings both use version 1.
// Fix the version in the relation.
// The wire offsets follow `anchor`.
const RECIPIENT_RECORD_VERSION: u16 = 1;
const RECIPIENT_RECORD_LOG_LEAF_VERSION: u16 = 1;

const _: () =
    assert!(RECIPIENT_RECORD_BYTES == 2 + ML_KEM768_PUBLIC_KEY_BYTES + SHA384_DIGEST_BYTES);
const _: () = assert!(OWNER_SPEND_LOCK_BYTES == 41);

/// The caller-owned result of constraining one output's immutable recipient
/// record and its complete 64-level recipient-record-log membership path.
///
/// Every field is an existing or derived circuit handle.  None is a host-side
/// verification result, public input, wire encoding, or proof boundary.
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedOutputRecipientMembership {
    pub(crate) record_index: Vec<Byte>,
    /// The private ML-KEM-768 public-key handles carried by the authenticated immutable record. A
    /// later K-PKE constraint must reuse this allocation; accepting an independently allocated
    /// equal key would leave the capsule decryptable under a different recipient record.
    pub(crate) ml_kem768_public_key: Vec<Byte>,
    pub(crate) recipient_record_digest: Vec<Byte>,
    pub(crate) recipient_record_leaf: Vec<Byte>,
    pub(crate) membership_path: ConstrainedMerkleSegmentChain,
}

/// Constrain record-log membership with the existing note opening's owner
/// commitment and record digest. Allocate the index, lock, ML-KEM key and path
/// from the membership witness in the same context.
pub(crate) fn constrain_output_recipient_membership_path<Value: IValue>(
    context: &mut Context<Value>,
    opening: &ConstrainedOutputNoteOpening,
    membership: RecipientMembershipWitness,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
    initial_link_blinding: &[u8; 32],
    continuation_blindings: &MerkleSegmentContinuationBlindings,
) -> ConstrainedOutputRecipientMembership {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    assert_eq!(transfer_statement_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(shared_opaque_k.len(), SHA384_DIGEST_BYTES);

    // Constrain bitness for the caller's statement and K wires here.
    // The opening constructor already checks its own fields.
    // Repeating the check here lets callers compose this link
    // with independently allocated public wires.
    require_boolean_bytes(context, transfer_statement_digest);
    require_boolean_bytes(context, shared_opaque_k);
    require_boolean_bytes(context, &opening.owner_authorization_commitment);
    require_boolean_bytes(context, &opening.recipient_record_digest);

    let record_index = private_bytes(context, &membership.record_index.to_be_bytes());
    let owner_spend_lock = private_bytes(context, &membership.owner_spend_lock);
    let ml_kem768_public_key = private_bytes(context, &membership.ml_kem768_public_key);

    let record_version = constant_bytes(context, &RECIPIENT_RECORD_VERSION.to_be_bytes());
    let mut canonical_record = Vec::with_capacity(RECIPIENT_RECORD_BYTES);
    canonical_record.extend_from_slice(&record_version);
    canonical_record.extend_from_slice(&ml_kem768_public_key);
    canonical_record.extend_from_slice(&opening.owner_authorization_commitment);
    assert_eq!(canonical_record.len(), RECIPIENT_RECORD_BYTES);

    let recipient_map_key =
        constrained_domain_hash_bytes(context, RECIPIENT_REGISTRY_KEY_DOMAIN, &[&owner_spend_lock]);
    let recipient_record_digest = constrained_domain_hash_bytes(
        context,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        &[&owner_spend_lock, &recipient_map_key, &canonical_record],
    );
    require_equal_bytes(
        context,
        &recipient_record_digest,
        &opening.recipient_record_digest,
    );

    let leaf_version = constant_bytes(context, &RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes());
    let recipient_record_leaf = constrained_domain_hash_bytes(
        context,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        &[
            &leaf_version,
            &record_index,
            &owner_spend_lock,
            &canonical_record,
        ],
    );
    #[cfg(test)]
    cost_reporter.mark("recipient/record-reconstruction", context);

    // Construct the first edge from the canonical leaf and index.
    // Pass those same wires into the existing chain
    // to keep the path bound to this leaf.
    let initial_link_blinding = private_bytes(context, initial_link_blinding);
    let initial_link_commitment = constrain_initial_segment_link(
        context,
        MerkleSegmentTree::RecipientRecordLog,
        transfer_statement_digest,
        shared_opaque_k,
        &record_index,
        &recipient_record_leaf,
        &initial_link_blinding,
    );
    #[cfg(test)]
    cost_reporter.mark("recipient/initial-link", context);
    let membership_path = constrain_merkle_segment_chain_from_initial(
        context,
        MerkleSegmentTree::RecipientRecordLog,
        transfer_statement_digest,
        shared_opaque_k,
        &record_index,
        &recipient_record_leaf,
        &initial_link_commitment,
        &membership.siblings,
        continuation_blindings,
    );
    #[cfg(test)]
    cost_reporter.mark("recipient/merkle64", context);
    require_equal_bytes(
        context,
        &membership_path.initial_link_commitment,
        &initial_link_commitment,
    );
    #[cfg(test)]
    cost_reporter.mark("recipient/initial-link-rebind", context);

    ConstrainedOutputRecipientMembership {
        record_index,
        ml_kem768_public_key,
        recipient_record_digest,
        recipient_record_leaf,
        membership_path,
    }
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(
        left.len(),
        right.len(),
        "fixed TSP-2 recipient fields have equal widths"
    );
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}
