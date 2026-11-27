//! Private transfers.
//!
//! A rule set runs them under one profile (`profile`).

pub(crate) mod admission_anchor;
pub(crate) mod capsule;
pub mod chain;
#[path = "classes/admission.rs"]
pub mod class_admission;
#[path = "registration/funded.rs"]
mod funded_registration;
#[path = "registration/frame.rs"]
pub mod registration_frame;
#[path = "registration/funding.rs"]
pub mod registration_funding;
#[cfg(test)]
#[path = "registration/funding_tests.rs"]
pub(crate) mod registration_funding_tests;
pub use registration_frame::{Tsp2RegistrationFrame, Tsp2RegistrationFrameError};
pub use registration_funding::{
    Tsp2RegistrationFeeQuote, tsp2_registration_fee_quote, tsp2_registration_funding_rules_digest,
};
#[path = "classes/frame.rs"]
pub mod class_frame;
#[path = "classes/prover_input.rs"]
pub(crate) mod class_prover_input;
#[path = "classes/statement.rs"]
pub mod class_statement;
#[cfg(test)]
pub(crate) mod constraint_manifest;
pub(crate) mod creation_lineage;
pub mod cut_items;
pub(crate) mod cut_transition;
pub(crate) mod envelope;
pub(crate) mod extension;
pub(crate) mod lane;
pub(crate) mod note_opening;
pub(crate) mod note_tree;
pub mod nullifier;
pub(crate) mod nullifier_set;
mod nullifier_update;
pub mod owner_authorization;
pub mod params;
pub(crate) mod private_note_log;
mod private_note_log_entry_bytes;
pub mod private_pool;
pub mod profile;
pub(crate) mod prover_input;
pub(crate) mod recipient_record_log;
pub mod recipient_registry;
pub mod recipient_registry_authorization;
pub(crate) mod recipient_registry_bundle;
pub(crate) mod relation;
pub(crate) mod resource;
pub(crate) mod state_record;
pub(crate) mod statement;
pub(crate) mod suite_binding;
pub mod suite_descriptor;
pub(crate) mod transfer_identity;
pub(crate) mod transition;
pub(crate) mod verifier_input;
pub mod wallet;

pub(crate) use admission_anchor::{Tsp2AdmissionAnchorContext, Tsp2AdmissionAnchorContextError};
#[cfg(test)]
pub(crate) use creation_lineage::tsp2_test_creation_lineage;
pub(crate) use creation_lineage::{Tsp2CreationLineage, Tsp2CreationLineageError};
pub(crate) use extension::{
    TSP2_STATE_EXTENSION_BYTES, TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2StateExtension,
    Tsp2StateExtensionError, tsp2_state_extension_descriptor_digest,
};
pub(crate) use note_opening::{
    Tsp2NoteCommitmentContext, Tsp2NoteOpeningError, tsp2_note_opening_descriptor_digest,
};
/// The depth of the note tree, which the node reports as the tree's capacity.
pub use note_tree::TSP2_NOTE_TREE_DEPTH;
pub(crate) use note_tree::{
    TSP2_NOTE_TREE_STATE_BYTES, Tsp2NoteTreeError, Tsp2NoteTreeState,
    tsp2_note_tree_descriptor_digest,
};
pub use nullifier::{
    TSP2_NOTE_NULLIFIER_DOMAIN, TSP2_NOTE_NULLIFIER_VERSION, Tsp2NoteNullifier,
    Tsp2NoteNullifierContext, Tsp2NoteNullifierError,
};
pub(crate) use nullifier_set::{
    Tsp2NullifierSet, Tsp2NullifierSetError, Tsp2NullifierSetNodeReader,
    Tsp2NullifierSetOverlayLimits, Tsp2NullifierSetUpdate, tsp2_nullifier_set_descriptor_digest,
};
pub use nullifier_update::{
    TSP2_NULLIFIER_UPDATE_MAX_ROWS, Tsp2NullifierUpdateError, Tsp2NullifierUpdateProof,
};
pub use owner_authorization::{
    TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN, TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION,
    TSP2_OWNER_AUTHORIZATION_SECRET_BYTES, Tsp2OwnerAuthorizationCommitment,
    Tsp2OwnerAuthorizationError, Tsp2OwnerAuthorizationSecret, tsp2_owner_authorization_commitment,
};
pub use params::Tsp2ConsensusParams;
pub(crate) use private_note_log::{
    TSP2_PRIVATE_NOTE_LOG_STATE_BYTES, Tsp2PrivateNoteLogError, Tsp2PrivateNoteLogState,
    tsp2_private_note_log_descriptor_digest,
};
pub use private_note_log_entry_bytes::{
    TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES, Tsp2PrivateNoteLogEntryBytes,
    Tsp2PrivateNoteLogEntryBytesError,
};
#[cfg(test)]
pub(crate) use recipient_record_log::{
    Tsp2RecipientRecordLog, Tsp2RecipientRecordLogMembershipWitness,
};
pub use recipient_record_log::{Tsp2RecipientRecordLogError, snapshot_record_row_key};
pub(crate) use recipient_record_log::{
    Tsp2RecipientRecordLogState, tsp2_recipient_record_log_descriptor_digest,
};
pub use recipient_registry::{
    MAX_TSP2_RECIPIENT_REGISTRY_PROOF_BYTES, TSP2_RECIPIENT_RECORD_BYTES,
    TSP2_RECIPIENT_RECORD_VERSION, TSP2_RECIPIENT_REGISTRY_KEY_DOMAIN,
    TSP2_RECIPIENT_REGISTRY_MAP_CONFIG, TSP2_RECIPIENT_REGISTRY_MAP_DOMAIN,
    TSP2_RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN, Tsp2RecipientRecord, Tsp2RecipientRegistry,
    Tsp2RecipientRegistryError, Tsp2RecipientRegistryMemoryNodeStore,
    Tsp2RecipientRegistryNodeReader, Tsp2RecipientRegistryProof, tsp2_recipient_registry_map_key,
};
pub use recipient_registry_authorization::{
    TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES, TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_CONTEXT,
    TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_DOMAIN, TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_VERSION,
    TSP2_RECIPIENT_REGISTRY_PUBLICATION_CONTEXT, Tsp2RecipientRegistryAuthorization,
    Tsp2RecipientRegistryAuthorizationError, tsp2_recipient_registry_authorization_statement,
};
#[cfg(test)]
pub(crate) use recipient_registry_bundle::Tsp2RecipientRegistryBundle;
pub use recipient_registry_bundle::Tsp2RecipientRegistryBundleError;
pub(crate) use recipient_registry_bundle::{
    Tsp2RecipientRegistryBundleState, tsp2_recipient_registry_bundle_descriptor_digest,
};
pub use resource::{TSP2_PRIVATE_FEE_BURN_DENOMINATOR, TSP2_PRIVATE_FEE_MULTIPLIER};
pub(crate) use state_record::Tsp2StateRecord;
pub(crate) use statement::{Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput};
pub(crate) use statement::{
    Tsp2PublicTransferStatement, Tsp2PublicTransferStatementError,
    tsp2_public_transfer_statement_descriptor_digest,
};
pub(crate) use suite_binding::{Tsp2BoundSuiteContext, Tsp2SuiteBinding};
pub use suite_descriptor::{
    TSP2_SUITE_DESCRIPTOR_BYTES, TSP2_SUITE_DESCRIPTOR_DOMAIN, TSP2_SUITE_DESCRIPTOR_VERSION,
    Tsp2SuiteDescriptor, Tsp2SuiteDescriptorError,
};
pub use transfer_identity::Tsp2TransferIdentityError;
pub(crate) use transfer_identity::{
    Tsp2TransferIntent, Tsp2TransferIntentId, Tsp2TransferIntentNonce, tsp2_note_id,
    tsp2_transfer_identity_descriptor_digest,
};

mod recovery_snapshot;
pub use recovery_snapshot::{
    TSP2_SNAPSHOT_NOTE_ROW_BYTES, Tsp2NoteLogReplay, Tsp2NoteLogReplayError, snapshot_note_row_key,
    snapshot_spend_row_key,
};

mod nullifier_key_stream;
pub use nullifier_key_stream::Tsp2NullifierKeyRootCheck;

mod admission_verifier;
pub use admission_verifier::Tsp2AdmissionVerifier;
