//! Backend-neutral manifest of the fixed-shape transfer relation: it commits the public grammar,
//! the private-witness classes and the constraint categories one proof must cover. No caller can
//! supply a shorter manifest or omit a component.

use super::capsule::tsp2_capsule_descriptor_digest;
use super::extension::tsp2_state_extension_descriptor_digest;
use super::note_tree::tsp2_note_tree_descriptor_digest;
use super::nullifier::{TSP2_NOTE_NULLIFIER_DOMAIN, TSP2_NOTE_NULLIFIER_VERSION};
use super::nullifier_set::tsp2_nullifier_set_descriptor_digest;
use super::owner_authorization::{
    TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN, TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION,
    TSP2_OWNER_AUTHORIZATION_SECRET_BYTES,
};
use super::private_note_log::tsp2_private_note_log_descriptor_digest;
use super::relation::tsp2_transfer_relation_descriptor_digest;
use super::resource::tsp2_resource_schedule_descriptor_digest;
use super::suite_binding::tsp2_suite_binding_descriptor_digest;
use super::transfer_identity::tsp2_transfer_identity_descriptor_digest;
use super::{
    tsp2_note_opening_descriptor_digest, tsp2_public_transfer_statement_descriptor_digest,
    tsp2_recipient_record_log_descriptor_digest, tsp2_recipient_registry_bundle_descriptor_digest,
    verifier_input::tsp2_verifier_instance_descriptor_digest,
};
use tenrai_auth::ML_KEM768_PUBLIC_KEY_BYTES;
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, sha384_domain_hash};
use thiserror::Error;

/// Version of the immutable transfer-constraint handoff.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_MANIFEST_VERSION: u16 = 1;
/// Domain for the canonical manifest digest.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_MANIFEST_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_TRANSFER_CONSTRAINT_MANIFEST_V1";
/// Domain for the immutable manifest grammar fingerprint.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_MANIFEST_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_TRANSFER_CONSTRAINT_MANIFEST_DESCRIPTOR_V1";

/// Offline grammar a backend must implement as one relation. This descriptor is explicit
/// about what it does *not* provide: a digest from this module is not proof acceptance.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_MANIFEST_DESCRIPTOR: &[u8] = b"TSP2-V4-TRANSFER-CONSTRAINT-MANIFEST-DESCRIPTOR\x00\
manifest_version:u16be=1\x00\
manifest_domain:TRAI_TSP2_V4_TRANSFER_CONSTRAINT_MANIFEST_V1\x00\
shape:transfer:2_confidential_sources:2_confidential_outputs\x00\
bindings:manifest_descriptor+transfer_relation_descriptor+public_statement_descriptor+verifier_instance_descriptor+note_opening_descriptor+capsule_descriptor+recipient_record_log_descriptor+recipient_registry_descriptor+note_tree_descriptor+permanent_nullifier_set_descriptor+resource_schedule_descriptor+state_extension_descriptor+private_note_log_descriptor+suite_binding_descriptor+transfer_identity_descriptor+owner_authorization_primitive_descriptor+nullifier_derivation_primitive_descriptor\x00\
atomic_handoff:has_no_separate_descriptor_yet;must_be_bound_by_exact_verifier_instance_and_state_extension_descriptors\x00\
public_components:public_statement+suite_binding+resource_schedule+authenticated_predecessor\x00\
private_source_components:note_tree_membership+note_opening+recipient_record_log_membership+owner_authorization_secret\x00\
cross_components:secret_derived_nullifier+ordered_output_identity+output_note_opening+output_recipient_record+exact_capsule_digest\x00\
private_output_components:exact_capsule_bytes+fips203_encapsulation_seed\x00\
arithmetic:unsigned_u128_value_balance+explicit_carries+minimum_note_value+fee_binding\x00\
execution_components:historic_anchor+current_nullifier_absence+authenticated_successor_lineage+atomic_install\x00\
component_rows:1=public_statement,2=suite_binding,3=resource_schedule,4=authenticated_predecessor,5=source_note_tree_membership,6=source_note_opening,7=source_recipient_record_log_membership,8=source_owner_authorization,9=source_nullifier,10=output_identity,11=output_note_opening,12=output_recipient_record,13=output_capsule_digest,14=output_capsule_construction,15=value_balance_and_ranges,16=execution_and_atomic_install\x00\
activation:rules_with_private_transfers\x00";

/// Number of fixed component rows in the canonical manifest.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT: usize = 16;
/// Number of descriptor fingerprints that bind this manifest to the current TSP-2 grammars.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_DESCRIPTOR_BINDING_COUNT: usize = 17;
/// Width of one SHA-384 protocol identifier.
const HASH384_BYTES: usize = 48;
/// Width of the offline canonical manifest.
pub(crate) const TSP2_TRANSFER_CONSTRAINT_MANIFEST_BYTES: usize = 2
    + 1
    + 1
    + (TSP2_TRANSFER_CONSTRAINT_DESCRIPTOR_BINDING_COUNT * HASH384_BYTES)
    + 1
    + (TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT * 3);

const TSP2_OWNER_AUTHORIZATION_PRIMITIVE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_OWNER_AUTHORIZATION_PRIMITIVE_DESCRIPTOR_V1";
const TSP2_OWNER_AUTHORIZATION_PRIMITIVE_DESCRIPTOR: &[u8] = b"TSP2-V4-OWNER-AUTHORIZATION-PRIMITIVE-DESCRIPTOR\x00\
hash:sha384_domain_hash(domain,parts)\x00\
parts:version:u16be+recipient_only_secret:bytes32+single_key_mldsa65_spend_lock:fixed_bytes+canonical_ml_kem_768_public_key:bytes1184\x00\
validity:secret_nonzero+owner_profile=single_key_mldsa65+owner_not_burn+ml_kem_public_key_canonical+commitment_nonzero\x00\
privacy:secret_private_witness_only+sender_must_not_supply_or_choose_secret\x00";
const TSP2_NULLIFIER_DERIVATION_PRIMITIVE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_NULLIFIER_DERIVATION_PRIMITIVE_DESCRIPTOR_V1";
const TSP2_NULLIFIER_DERIVATION_PRIMITIVE_DESCRIPTOR: &[u8] = b"TSP2-V4-NULLIFIER-DERIVATION-PRIMITIVE-DESCRIPTOR\x00\
hash:sha384_domain_hash(domain,parts)\x00\
parts:version:u16be+chain_id:hash384+creation_suite_namespace_digest:hash384+note_leaf_index:u64be+note_id:hash384+note_commitment:hash384+recipient_record_digest:hash384+owner_authorization_commitment:hash384+recipient_only_secret:bytes32\x00\
validity:chain_id_nonzero+suite_namespace_nonzero+note_id_nonzero+note_commitment_nonzero+recipient_record_digest_nonzero+nullifier_nonzero\x00\
privacy:source_leaf_and_secret_private_witness_only+public_nullifier_has_no_source_coordinate\x00";

/// Groups the fixed relation requirements for backend review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Tsp2ConstraintCategory {
    PublicInstance = 1,
    SourceMembership = 2,
    Ownership = 3,
    Nullifier = 4,
    OutputBinding = 5,
    Capsule = 6,
    ValueAndRange = 7,
    ExecutionSafety = 8,
}

/// Identifies whether a component is public, private, cross-bound, or an
/// atomic execution requirement. These tags describe a circuit; they
/// do not disclose a witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Tsp2ConstraintScope {
    Public = 1,
    PrivateWitness = 2,
    CrossBinding = 3,
    AtomicExecution = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tsp2ConstraintComponent {
    id: Tsp2ConstraintComponentId,
    category: Tsp2ConstraintCategory,
    scope: Tsp2ConstraintScope,
}

/// Stable, reviewable rows of the fixed Transfer-2x2 constraint manifest.
/// The numeric representation is part of the offline canonical artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Tsp2ConstraintComponentId {
    PublicStatement = 1,
    SuiteBinding = 2,
    ResourceSchedule = 3,
    AuthenticatedPredecessor = 4,
    SourceNoteTreeMembership = 5,
    SourceNoteOpening = 6,
    SourceRecipientRecordLogMembership = 7,
    SourceOwnerAuthorization = 8,
    SourceNullifier = 9,
    OutputIdentity = 10,
    OutputNoteOpening = 11,
    OutputRecipientRecord = 12,
    OutputCapsuleDigest = 13,
    OutputCapsuleConstruction = 14,
    ValueBalanceAndRanges = 15,
    ExecutionAndAtomicInstall = 16,
}

const COMPONENTS: [Tsp2ConstraintComponent; TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT] = [
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::PublicStatement,
        category: Tsp2ConstraintCategory::PublicInstance,
        scope: Tsp2ConstraintScope::Public,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SuiteBinding,
        category: Tsp2ConstraintCategory::PublicInstance,
        scope: Tsp2ConstraintScope::Public,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::ResourceSchedule,
        category: Tsp2ConstraintCategory::PublicInstance,
        scope: Tsp2ConstraintScope::Public,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::AuthenticatedPredecessor,
        category: Tsp2ConstraintCategory::PublicInstance,
        scope: Tsp2ConstraintScope::Public,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SourceNoteTreeMembership,
        category: Tsp2ConstraintCategory::SourceMembership,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SourceNoteOpening,
        category: Tsp2ConstraintCategory::SourceMembership,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SourceRecipientRecordLogMembership,
        category: Tsp2ConstraintCategory::SourceMembership,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SourceOwnerAuthorization,
        category: Tsp2ConstraintCategory::Ownership,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::SourceNullifier,
        category: Tsp2ConstraintCategory::Nullifier,
        scope: Tsp2ConstraintScope::CrossBinding,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::OutputIdentity,
        category: Tsp2ConstraintCategory::OutputBinding,
        scope: Tsp2ConstraintScope::CrossBinding,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::OutputNoteOpening,
        category: Tsp2ConstraintCategory::OutputBinding,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::OutputRecipientRecord,
        category: Tsp2ConstraintCategory::OutputBinding,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::OutputCapsuleDigest,
        category: Tsp2ConstraintCategory::Capsule,
        scope: Tsp2ConstraintScope::CrossBinding,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::OutputCapsuleConstruction,
        category: Tsp2ConstraintCategory::Capsule,
        scope: Tsp2ConstraintScope::PrivateWitness,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::ValueBalanceAndRanges,
        category: Tsp2ConstraintCategory::ValueAndRange,
        scope: Tsp2ConstraintScope::CrossBinding,
    },
    Tsp2ConstraintComponent {
        id: Tsp2ConstraintComponentId::ExecutionAndAtomicInstall,
        category: Tsp2ConstraintCategory::ExecutionSafety,
        scope: Tsp2ConstraintScope::AtomicExecution,
    },
];

fn tsp2_owner_authorization_primitive_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_OWNER_AUTHORIZATION_PRIMITIVE_DESCRIPTOR_DOMAIN,
        &[
            TSP2_OWNER_AUTHORIZATION_PRIMITIVE_DESCRIPTOR,
            TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
            &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
            &(TSP2_OWNER_AUTHORIZATION_SECRET_BYTES as u32).to_be_bytes(),
            &(SPEND_LOCK_BYTES as u32).to_be_bytes(),
            &(ML_KEM768_PUBLIC_KEY_BYTES as u32).to_be_bytes(),
        ],
    )
}

fn tsp2_nullifier_derivation_primitive_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_NULLIFIER_DERIVATION_PRIMITIVE_DESCRIPTOR_DOMAIN,
        &[
            TSP2_NULLIFIER_DERIVATION_PRIMITIVE_DESCRIPTOR,
            TSP2_NOTE_NULLIFIER_DOMAIN,
            &TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes(),
            &(TSP2_OWNER_AUTHORIZATION_SECRET_BYTES as u32).to_be_bytes(),
            tsp2_owner_authorization_primitive_descriptor_digest().as_bytes(),
        ],
    )
}

/// Stable, reviewable positions of the grammar fingerprints in the canonical manifest. Each
/// discriminant is also its byte-array position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Tsp2ConstraintDescriptorBindingId {
    Manifest = 0,
    TransferRelation = 1,
    PublicStatement = 2,
    VerifierInstance = 3,
    NoteOpening = 4,
    Capsule = 5,
    RecipientRecordLog = 6,
    RecipientRegistry = 7,
    NoteTree = 8,
    PermanentNullifierSet = 9,
    ResourceSchedule = 10,
    StateExtension = 11,
    PrivateNoteLog = 12,
    SuiteBinding = 13,
    TransferIdentity = 14,
    OwnerAuthorizationPrimitive = 15,
    NullifierDerivationPrimitive = 16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tsp2ConstraintDescriptorBinding {
    id: Tsp2ConstraintDescriptorBindingId,
    digest: Hash384,
}

fn descriptor_bindings()
-> [Tsp2ConstraintDescriptorBinding; TSP2_TRANSFER_CONSTRAINT_DESCRIPTOR_BINDING_COUNT] {
    [
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::Manifest,
            digest: Tsp2TransferConstraintManifest::descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::TransferRelation,
            digest: tsp2_transfer_relation_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::PublicStatement,
            digest: tsp2_public_transfer_statement_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::VerifierInstance,
            digest: tsp2_verifier_instance_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::NoteOpening,
            digest: tsp2_note_opening_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::Capsule,
            digest: tsp2_capsule_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::RecipientRecordLog,
            digest: tsp2_recipient_record_log_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::RecipientRegistry,
            digest: tsp2_recipient_registry_bundle_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::NoteTree,
            digest: tsp2_note_tree_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::PermanentNullifierSet,
            digest: tsp2_nullifier_set_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::ResourceSchedule,
            digest: tsp2_resource_schedule_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::StateExtension,
            digest: tsp2_state_extension_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::PrivateNoteLog,
            digest: tsp2_private_note_log_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::SuiteBinding,
            digest: tsp2_suite_binding_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::TransferIdentity,
            digest: tsp2_transfer_identity_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::OwnerAuthorizationPrimitive,
            digest: tsp2_owner_authorization_primitive_descriptor_digest(),
        },
        Tsp2ConstraintDescriptorBinding {
            id: Tsp2ConstraintDescriptorBindingId::NullifierDerivationPrimitive,
            digest: tsp2_nullifier_derivation_primitive_descriptor_digest(),
        },
    ]
}

/// Immutable, backend-neutral map of everything one TSP-2 transfer
/// proof must cover. It carries no instance values or witness material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2TransferConstraintManifest;

impl Tsp2TransferConstraintManifest {
    /// Returns the sole fixed Transfer-2x2 manifest. There is no caller-configurable constructor.
    pub(crate) const fn canonical() -> Self {
        Self
    }

    /// Returns the descriptor fingerprint that fixes the manifest grammar.
    pub(crate) fn descriptor_digest() -> Hash384 {
        sha384_domain_hash(
            TSP2_TRANSFER_CONSTRAINT_MANIFEST_DESCRIPTOR_DOMAIN,
            &[TSP2_TRANSFER_CONSTRAINT_MANIFEST_DESCRIPTOR],
        )
    }

    /// Serializes the fixed offline contract in one unambiguous byte order.
    pub(crate) fn canonical_bytes(self) -> [u8; TSP2_TRANSFER_CONSTRAINT_MANIFEST_BYTES] {
        let mut bytes = [0_u8; TSP2_TRANSFER_CONSTRAINT_MANIFEST_BYTES];
        let mut offset = 0;
        put(
            &mut bytes,
            &mut offset,
            &TSP2_TRANSFER_CONSTRAINT_MANIFEST_VERSION.to_be_bytes(),
        );
        put(&mut bytes, &mut offset, &[2]);
        put(&mut bytes, &mut offset, &[2]);
        for binding in descriptor_bindings() {
            put(&mut bytes, &mut offset, binding.digest.as_bytes());
        }
        put(
            &mut bytes,
            &mut offset,
            &[TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT as u8],
        );
        for component in COMPONENTS {
            put(
                &mut bytes,
                &mut offset,
                &[
                    component.id as u8,
                    component.category as u8,
                    component.scope as u8,
                ],
            );
        }
        debug_assert_eq!(offset, bytes.len());
        bytes
    }

    /// Returns the domain-separated fingerprint consumed by backend tooling.
    /// It is not proof acceptance and cannot authorize execution.
    pub(crate) fn digest(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_TRANSFER_CONSTRAINT_MANIFEST_DOMAIN, &[&bytes])
    }

    /// Fails closed unless `bytes` are the one canonical offline manifest.
    /// The function exists for build tooling and vectors, not network input.
    pub(crate) fn validate_canonical_bytes(
        bytes: &[u8],
    ) -> Result<(), Tsp2TransferConstraintManifestError> {
        if bytes.len() != TSP2_TRANSFER_CONSTRAINT_MANIFEST_BYTES {
            return Err(Tsp2TransferConstraintManifestError::Length);
        }
        if bytes != Self::canonical().canonical_bytes() {
            return Err(Tsp2TransferConstraintManifestError::NonCanonical);
        }
        Ok(())
    }
}

fn put<const N: usize>(bytes: &mut [u8; N], offset: &mut usize, value: &[u8]) {
    let end = *offset + value.len();
    bytes[*offset..end].copy_from_slice(value);
    *offset = end;
}

/// Fail-closed errors while reading the offline canonical artifact.
#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2TransferConstraintManifestError {
    #[error("the TSP-2 transfer constraint manifest has the wrong canonical length")]
    Length,
    #[error("the TSP-2 transfer constraint manifest is not the exact canonical artifact")]
    NonCanonical,
}

#[cfg(test)]
mod tests;
