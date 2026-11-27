//! Private transfer constraints. Check the owner secret against the anchored
//! recipient record. Bind note commitments, nullifiers and the value balance.
//! The segmented relation also constrains ML-KEM, KDF and AEAD for the capsules.

use circuit_common::{
    N_RESERVED,
    finalize::{add_zk_blinding, pad_context},
};
use circuits::{
    context::{Context, FinalizedContext, Var},
    eval,
    ivalue::{IValue, NoValue},
    ops::{Guess, eq},
    wrappers::{M31Wrapper, U16Wrapper},
};
use stwo::core::fields::{m31::M31, qm31::QM31};

use crate::{
    balance::BLINDING_ROWS,
    balance::LIMBS,
    balance::Tsp2StatementDigestBinding,
    balance::build_balance_constraints,
    hash::sha384::{
        Byte, NOTE_TREE_MEMBERSHIP_LEVELS, NoteBranchWitness, NoteLeafWitness,
        NoteMembershipWitness, SHA384_DIGEST_BYTES, constant_bytes,
        constrain_note_membership_root_from_parts, constrained_domain_hash_bytes,
        constrained_domain_hash_claim, domain_hash_reference, note_branch_hash_reference,
        note_leaf_hash_reference, private_bytes, private_u16_be, select_branch_children,
        u64_be_direction_bit,
    },
    hash::sha384_batch::{
        Sha384BatchCallKind, Sha384BatchCallWitness, Sha384BatchError, Sha384BatchPlan,
        Sha384BatchWitness,
    },
    hash::sha512_air::{Sha512AirWitness, Sha512AirWitnessError},
    relation::anchor::{
        AnchorWitness, ML_KEM768_PUBLIC_KEY_BYTES, NOTE_TREE_STATE_DOMAIN, OWNER_SPEND_LOCK_BYTES,
        PRIVATE_NOTE_LOG_STATE_DOMAIN, RECIPIENT_LOG_CURSOR_OFFSET, RECIPIENT_LOG_ROOT_OFFSET,
        RECIPIENT_LOG_STATE_BYTES, RECIPIENT_RECORD_BYTES, RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN, RECIPIENT_RECORD_LOG_STATE_DOMAIN,
        RECIPIENT_REGISTRY_BUNDLE_DOMAIN, RECIPIENT_REGISTRY_KEY_DOMAIN,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN, RecipientMembershipWitness,
        STATE_EXTENSION_ROOT_DOMAIN, TREE_DEPTH, note_tree_descriptor_digest,
        note_tree_state_parts, private_note_log_descriptor_digest, private_note_log_state_parts,
        recipient_record_bytes, recipient_record_digest_reference, recipient_record_leaf_reference,
        recipient_record_log_descriptor_digest, recipient_record_log_state_parts,
        recipient_registry_bundle_parts, recipient_registry_descriptor_digest,
        state_extension_parts,
    },
};
#[cfg(test)]
use crate::{
    hash::sha384::note_membership_root_reference,
    relation::anchor::{
        recipient_record_branch_reference, recipient_record_membership_root_reference,
        state_extension_root_reference,
    },
};

mod air_input;
pub(crate) use air_input::*;
mod air_checks;
use air_checks::validate_direct_air_copy_constraints;
#[cfg(test)]
pub(crate) use air_checks::{direct_air_layout_detached_trace_fixture, direct_air_layout_fixture};
mod batch_witness;
pub(crate) use batch_witness::*;
mod witness_checks;
pub(crate) use witness_checks::*;
mod statement_fields;
pub(crate) use statement_fields::*;
mod constraints;
pub(crate) use constraints::*;
mod anchor;
pub(crate) use anchor::*;
mod reference;
pub(crate) use reference::*;

const TSP2_NOTE_OPENING_VERSION: u16 = 2;
const TSP2_NOTE_COMMITMENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_COMMITMENT_V2";
const TSP2_CREATION_LINEAGE_VERSION: u16 = 1;
const TSP2_CREATION_LINEAGE_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CREATION_LINEAGE_V1";
const TSP2_NOTE_NULLIFIER_VERSION: u16 = 1;
const TSP2_NOTE_NULLIFIER_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_NULLIFIER_V1";
const TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION: u16 = 1;
const TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN: &[u8] =
    b"TRAI_TSP2_OWNER_AUTHORIZATION_COMMITMENT_V1";
pub(crate) const TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION: u16 = 3;
pub(crate) const TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_V3";
const TSP2_PUBLIC_TRANSFER_ANCHOR_BYTES: usize = 8 + (3 * SHA384_DIGEST_BYTES);
const TSP2_PUBLIC_TRANSFER_OUTPUT_BYTES: usize = 2 * SHA384_DIGEST_BYTES;
const TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES: usize = 2
    + 2
    + (4 * SHA384_DIGEST_BYTES)
    + (2 * 8)
    + (LIMBS * 2)
    + 32
    + TSP2_PUBLIC_TRANSFER_ANCHOR_BYTES
    + (2 * SHA384_DIGEST_BYTES)
    + (2 * TSP2_PUBLIC_TRANSFER_OUTPUT_BYTES);
const TSP2_TRANSFER_INTENT_VERSION: u16 = 1;
const TSP2_TRANSFER_INTENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_TRANSFER_INTENT_V1";
const TSP2_NOTE_ID_VERSION: u16 = 1;
const TSP2_NOTE_ID_DOMAIN: &[u8] = b"TRAI_TSP2_V4_NOTE_ID_V1";
const TSP2_CAPSULE_VERSION: u16 = 1;
const TSP2_CAPSULE_SUITE_ID: u16 = 1;
const TSP2_CAPSULE_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CAPSULE_DIGEST_V1";
const OWNER_AUTHORIZATION_SECRET_BYTES: usize = 32;
const NOTE_BLINDING_BYTES: usize = 32;
const CREATION_LINEAGE_BYTES: usize = 2 + 8 + SHA384_DIGEST_BYTES * 2;
const TSP2_CAPSULE_BYTES: usize = 1_420;
const TSP2_CAPSULE_CREATION_SUITE_OFFSET: usize = 4;
const TSP2_CAPSULE_CREATION_SUITE_END: usize =
    TSP2_CAPSULE_CREATION_SUITE_OFFSET + SHA384_DIGEST_BYTES;
const TSP2_NOTE_TREE_LEAF_VERSION: u16 = 2;
const TSP2_NOTE_TREE_BRANCH_VERSION: u16 = 2;
const TSP2_NOTE_TREE_STATE_VERSION: u16 = 2;
const TSP2_PRIVATE_NOTE_LOG_STATE_VERSION: u16 = 2;
const TSP2_RECIPIENT_RECORD_VERSION: u16 = 1;
const TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION: u16 = 1;
const TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION: u16 = 1;
const TSP2_RECIPIENT_REGISTRY_BUNDLE_VERSION: u16 = 1;
const TSP2_STATE_EXTENSION_FORMAT_VERSION: u16 = 4;
const TSP2_RESOURCE_SCHEDULE_VERSION: u16 = 3;
const TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_V4_RESOURCE_SCHEDULE_DIGEST_V3";
pub(crate) const TSP2_RESOURCE_SCHEDULE_BYTES: usize = 2 + (16 * 8) + 16 + (8 * 8) + 16;
const TSP2_RESOURCE_FIELD_COUNT: usize = 8;
const TSP2_RESOURCE_U64_BYTES: usize = 8;
const TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET: usize = 2;
const TSP2_RESOURCE_TRANSFER_LIMITS_END: usize =
    TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET + (TSP2_RESOURCE_FIELD_COUNT * TSP2_RESOURCE_U64_BYTES);
const TSP2_RESOURCE_CUT_LIMITS_OFFSET: usize = TSP2_RESOURCE_TRANSFER_LIMITS_END;
const TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET: usize = 2 + (16 * 8);
const TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END: usize =
    TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET + (LIMBS * 2);
const TSP2_RESOURCE_MASS_RULES_OFFSET: usize = TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END;
const TSP2_RESOURCE_MASS_RULES_END: usize =
    TSP2_RESOURCE_MASS_RULES_OFFSET + (TSP2_RESOURCE_FIELD_COUNT * TSP2_RESOURCE_U64_BYTES);
const TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_OFFSET: usize = TSP2_RESOURCE_MASS_RULES_END;
const TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_END: usize =
    TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_OFFSET + (LIMBS * 2);

const TSP2_RESOURCE_WIRE_BYTES_INDEX: usize = 0;
const TSP2_RESOURCE_PROOF_BYTES_INDEX: usize = 1;
const TSP2_RESOURCE_QUEUE_BYTES_INDEX: usize = 4;

// These values form a valid test schedule.
// The relation hashes the full schedule preimage
// and reads its fee floor from the bound bytes.
const RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_ATOMS: [u16; LIMBS] = [1_000, 0, 0, 0, 0, 0, 0, 0];

/// `membership` carries the fixed-width TSP-2 note-tree path. The remaining fields reconstruct the
/// note-opening, owner-authorization commitment, and nullifier preimages. The raw owner lock and
/// ML-KEM public key are bound by the owner commitment and, in the composed relation, by the
/// immutable recipient-record membership proof. Their ML-KEM and capsule cryptographic validity
/// remain outside this relation.
#[derive(Clone, Copy)]
pub(crate) struct FullRelationSourceWitness {
    pub(crate) membership: NoteMembershipWitness,
    pub(crate) creation_chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) value_atoms: [u16; LIMBS],
    pub(crate) recipient_record_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) owner_authorization_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_blinding: [u8; NOTE_BLINDING_BYTES],
    pub(crate) owner_authorization_secret: [u8; OWNER_AUTHORIZATION_SECRET_BYTES],
    pub(crate) owner_spend_lock: [u8; OWNER_SPEND_LOCK_BYTES],
    pub(crate) ml_kem768_public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
    pub(crate) creation_admission_anchor_height: u64,
    pub(crate) creation_admission_anchor_digest: [u8; SHA384_DIGEST_BYTES],
}

/// The historical finalized-state anchor serialized in the TSP-2 public statement. The composed
/// relation reconstructs the TSP-2 extension root from private state descriptors and binds it to
/// `private_state_root`. Local certified -cut installation must still authenticate this public
/// historical anchor against the chain's finalized state.
#[derive(Clone, Copy)]
pub(crate) struct FullRelationHistoricAnchor {
    pub(crate) height: u64,
    pub(crate) cut_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) state_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) private_state_root: [u8; SHA384_DIGEST_BYTES],
}

#[derive(Clone, Copy)]
pub(crate) struct FullRelationStatementContext {
    pub(crate) chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) protocol_version: u16,
    pub(crate) rules_hash: [u8; SHA384_DIGEST_BYTES],
    pub(crate) resource_schedule_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) valid_from_height: u64,
    pub(crate) valid_until_height: u64,
    pub(crate) intent_nonce: [u8; 32],
    pub(crate) historic_anchor: FullRelationHistoricAnchor,
}

/// Fixed-width resource schedule witness. The proof binds its digest and reads
/// the note floor from the same bytes. Admission authorizes the active schedule.
#[derive(Clone, Copy)]
pub(crate) struct FullRelationResourceScheduleWitness {
    pub(crate) canonical_bytes: [u8; TSP2_RESOURCE_SCHEDULE_BYTES],
}

impl FullRelationResourceScheduleWitness {
    /// The fixture uses this instead of independently re-parsing the schedule
    /// bytes.
    pub(crate) fn minimum_note_value_atoms(self) -> [u16; LIMBS] {
        let encoded = &self.canonical_bytes[TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET
            ..TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END];
        let mut limbs = [0_u16; LIMBS];
        for (index, bytes) in encoded.chunks_exact(2).rev().enumerate() {
            limbs[index] = u16::from_be_bytes(
                bytes
                    .try_into()
                    .expect("the fixed TSP-2 floor has exact u16 limbs"),
            );
        }
        limbs
    }
}

/// The fixed TSP-2 schedule grammar includes structural bounds which must not be delegated to a
/// node-local fee policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResourceScheduleInvariantViolation {
    ZeroTransferLimit { resource: u8 },
    ZeroCutLimit { resource: u8 },
    ZeroMassWeight { resource: u8 },
    ZeroMinimumFeePerMass,
    TransferProofLimitExceedsWireLimit,
    CutProofLimitExceedsWireLimit,
    TransferQueueLimitBelowWireLimit,
    CutQueueLimitBelowWireLimit,
    TransferLimitExceedsCutLimit { resource: u8 },
}

impl std::fmt::Display for ResourceScheduleInvariantViolation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroTransferLimit { resource } => {
                write!(formatter, "transfer resource limit {resource} is zero")
            }
            Self::ZeroCutLimit { resource } => {
                write!(formatter, "cut resource limit {resource} is zero")
            }
            Self::ZeroMassWeight { resource } => {
                write!(formatter, "resource mass weight {resource} is zero")
            }
            Self::ZeroMinimumFeePerMass => formatter.write_str("minimum fee per mass is zero"),
            Self::TransferProofLimitExceedsWireLimit => {
                formatter.write_str("transfer proof-byte limit exceeds wire-byte limit")
            }
            Self::CutProofLimitExceedsWireLimit => {
                formatter.write_str("cut proof-byte limit exceeds wire-byte limit")
            }
            Self::TransferQueueLimitBelowWireLimit => {
                formatter.write_str("transfer queue-byte limit is below wire-byte limit")
            }
            Self::CutQueueLimitBelowWireLimit => {
                formatter.write_str("cut queue-byte limit is below wire-byte limit")
            }
            Self::TransferLimitExceedsCutLimit { resource } => {
                write!(
                    formatter,
                    "transfer resource limit {resource} exceeds its cut limit"
                )
            }
        }
    }
}

/// One sender-constructed private TSP-2 output note.
///
/// The recipient record digest and owner-authorization commitment are hidden inside the note
/// commitment. `capsule_bytes` are bound to the public capsule digest and fixed header grammar.
#[derive(Clone, Copy)]
pub(crate) struct FullRelationOutputWitness {
    pub(crate) note_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) value_atoms: [u16; LIMBS],
    pub(crate) recipient_record_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) owner_authorization_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) note_blinding: [u8; NOTE_BLINDING_BYTES],
    pub(crate) capsule_bytes: [u8; TSP2_CAPSULE_BYTES],
    pub(crate) floor_remainder: [u16; LIMBS],
    pub(crate) floor_borrow_bits: [u16; LIMBS],
}

#[derive(Clone, Copy)]
pub(crate) struct FullRelationWitness {
    pub(crate) sources: [FullRelationSourceWitness; 2],
    pub(crate) statement: FullRelationStatementContext,
    pub(crate) resource_schedule: FullRelationResourceScheduleWitness,
    pub(crate) outputs: [FullRelationOutputWitness; 2],
    pub(crate) anchor: AnchorWitness,
    pub(crate) fee: [u16; LIMBS],
    pub(crate) carry_codes: [u16; LIMBS],
}

impl FullRelationWitness {
    pub(crate) fn topology_fixture() -> Self {
        let first_leaf = NoteLeafWitness {
            leaf_index: 0,
            note_commitment: [0; SHA384_DIGEST_BYTES],
            capsule_digest: [0; SHA384_DIGEST_BYTES],
            creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
        };
        let second_leaf = NoteLeafWitness {
            leaf_index: 1,
            note_commitment: [0; SHA384_DIGEST_BYTES],
            capsule_digest: [0; SHA384_DIGEST_BYTES],
            creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
        };
        Self {
            sources: [
                FullRelationSourceWitness {
                    membership: NoteMembershipWitness {
                        leaf: first_leaf,
                        siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
                    },
                    creation_chain_id: [0; SHA384_DIGEST_BYTES],
                    creation_suite_binding_digest: [0; SHA384_DIGEST_BYTES],
                    note_id: [0; SHA384_DIGEST_BYTES],
                    value_atoms: [0; LIMBS],
                    recipient_record_digest: [0; SHA384_DIGEST_BYTES],
                    owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
                    note_blinding: [0; NOTE_BLINDING_BYTES],
                    owner_authorization_secret: [0; OWNER_AUTHORIZATION_SECRET_BYTES],
                    owner_spend_lock: [0; OWNER_SPEND_LOCK_BYTES],
                    ml_kem768_public_key: [0; ML_KEM768_PUBLIC_KEY_BYTES],
                    creation_admission_anchor_height: 0,
                    creation_admission_anchor_digest: [0; SHA384_DIGEST_BYTES],
                },
                FullRelationSourceWitness {
                    membership: NoteMembershipWitness {
                        leaf: second_leaf,
                        siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
                    },
                    creation_chain_id: [0; SHA384_DIGEST_BYTES],
                    creation_suite_binding_digest: [0; SHA384_DIGEST_BYTES],
                    note_id: [0; SHA384_DIGEST_BYTES],
                    value_atoms: [0; LIMBS],
                    recipient_record_digest: [0; SHA384_DIGEST_BYTES],
                    owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
                    note_blinding: [0; NOTE_BLINDING_BYTES],
                    owner_authorization_secret: [0; OWNER_AUTHORIZATION_SECRET_BYTES],
                    owner_spend_lock: [0; OWNER_SPEND_LOCK_BYTES],
                    ml_kem768_public_key: [0; ML_KEM768_PUBLIC_KEY_BYTES],
                    creation_admission_anchor_height: 0,
                    creation_admission_anchor_digest: [0; SHA384_DIGEST_BYTES],
                },
            ],
            statement: FullRelationStatementContext {
                chain_id: [0; SHA384_DIGEST_BYTES],
                suite_binding_digest: [0; SHA384_DIGEST_BYTES],
                protocol_version: 0,
                rules_hash: [0; SHA384_DIGEST_BYTES],
                resource_schedule_digest: [0; SHA384_DIGEST_BYTES],
                valid_from_height: 0,
                valid_until_height: 0,
                intent_nonce: [0; 32],
                historic_anchor: FullRelationHistoricAnchor {
                    height: 0,
                    cut_id: [0; SHA384_DIGEST_BYTES],
                    state_root: [0; SHA384_DIGEST_BYTES],
                    private_state_root: [0; SHA384_DIGEST_BYTES],
                },
            },
            resource_schedule: FullRelationResourceScheduleWitness {
                canonical_bytes: [0; TSP2_RESOURCE_SCHEDULE_BYTES],
            },
            outputs: [
                FullRelationOutputWitness {
                    note_id: [0; SHA384_DIGEST_BYTES],
                    value_atoms: [0; LIMBS],
                    recipient_record_digest: [0; SHA384_DIGEST_BYTES],
                    owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
                    note_blinding: [0; NOTE_BLINDING_BYTES],
                    capsule_bytes: [0; TSP2_CAPSULE_BYTES],
                    floor_remainder: [0; LIMBS],
                    floor_borrow_bits: [0; LIMBS],
                },
                FullRelationOutputWitness {
                    note_id: [0; SHA384_DIGEST_BYTES],
                    value_atoms: [0; LIMBS],
                    recipient_record_digest: [0; SHA384_DIGEST_BYTES],
                    owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
                    note_blinding: [0; NOTE_BLINDING_BYTES],
                    capsule_bytes: [0; TSP2_CAPSULE_BYTES],
                    floor_remainder: [0; LIMBS],
                    floor_borrow_bits: [0; LIMBS],
                },
            ],
            anchor: AnchorWitness::zero(),
            fee: [0; LIMBS],
            carry_codes: [crate::balance::BALANCE_CARRY_ZERO; LIMBS],
        }
    }
}

/// The verifier owns one losslessly encoded 48-byte output digest. The ordered nullifiers are
/// supplied only as the local parser/relation inputs needed to reconstruct that statement; they are
/// hashed in their canonical positions before the digest is bound.
#[derive(Clone, Copy)]
pub(crate) struct FullRelationPublicInputs {
    pub(crate) statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
}

impl FullRelationPublicInputs {
    fn topology_fixture() -> Self {
        Self {
            statement_digest: [0; SHA384_DIGEST_BYTES],
            ordered_nullifiers: [[0; SHA384_DIGEST_BYTES]; 2],
        }
    }

    /// The public statement has two fixed nullifier slots. They must be
    /// strictly ordered before any proof work: this excludes both a repeated
    /// source note and an ambiguous source ordering at the public boundary.
    /// The eventual envelope parser and verifier admission path must enforce
    /// the same canonical ordering before invoking a prover backend.
    fn validate(self) -> Result<(), FullRelationHashBatchError> {
        if self.ordered_nullifiers.contains(&[0; SHA384_DIGEST_BYTES]) {
            return Err(FullRelationHashBatchError::ZeroPublicNullifier);
        }
        if self.ordered_nullifiers[0] >= self.ordered_nullifiers[1] {
            return Err(FullRelationHashBatchError::PublicNullifiersNotStrictlyAscending);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
