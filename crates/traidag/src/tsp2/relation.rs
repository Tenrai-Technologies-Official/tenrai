//! Private relation contexts for a fixed-shape TSP-2 transfer.

#[cfg(test)]
use super::Tsp2SuiteBinding;
use super::capsule::tsp2_capsule_descriptor_digest;
use super::{
    Tsp2AdmissionAnchorContext, Tsp2BoundSuiteContext, Tsp2CreationLineage,
    Tsp2NoteCommitmentContext, Tsp2NoteOpeningError, Tsp2PublicTransferStatement,
    Tsp2PublicTransferStatementError, Tsp2StateRecord, Tsp2TransferIdentityError, tsp2_note_id,
    tsp2_note_opening_descriptor_digest, tsp2_recipient_record_log_descriptor_digest,
    tsp2_recipient_registry_bundle_descriptor_digest, tsp2_transfer_identity_descriptor_digest,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Version of the TSP-2 transfer-relation contract.
#[cfg(test)]
pub(crate) const TSP2_TRANSFER_RELATION_VERSION: u16 = 13;
/// Domain for the immutable TSP-2 transfer-relation contract fingerprint.
pub(crate) const TSP2_TRANSFER_RELATION_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_TRANSFER_RELATION_DESCRIPTOR_V13";

/// Requirements for the one-proof TSP-2 transfer relation.
///
/// The TSP-2 suite binding commits this digest, so later code cannot silently weaken the one-proof
/// contract.
pub(crate) const TSP2_TRANSFER_RELATION_DESCRIPTOR: &[u8] = b"TSP2-V4-TRANSFER-RELATION-DESCRIPTOR\x00\
relation_version:u16be=13\x00\
shape:transfer:2_confidential_sources:2_confidential_outputs\x00\
public_instance:canonical_v4_public_transfer_statement_digest_including_exact_nonzero_resource_schedule_digest\x00\
suite_pair:exact_v4_binding_plus_matching_generic_suite_descriptor_before_relation_assembly+not_profile_qualification\x00\
source_witness_only:append_only_note_tree_membership(note_leaf_index+note_id+note_commitment+capsule_digest+creation_lineage_commitment+path)+exact_v4_note_opening+recipient_record_log_membership+recipient_owner_authorization_secret\x00\
recipient_membership_layout:exact_recipient_record_log_descriptor_digest+exact_recipient_registry_v4_bundle_descriptor_digest\x00\
note_opening:exact_transitively_bound_v4_note_opening_descriptor_digest\x00\
source_nullifier:recompute_exact_canonical_secret_derived_nullifier+match_ordered_public_statement_field\x00\
output_identity:exact_transitively_bound_v4_transfer_identity_descriptor_digest+local_intent_id_then_output_position\x00\
output_witness_only:canonical_v4_note_id+note_opening+recipient_record+exact_transitively_bound_v4_capsule_descriptor_digest+exact_capsule_bytes\x00\
output_binding:recompute_same_position_note_commitment_and_capsule_digest+locally_derived_creation_lineage(admission_anchor_height+full_admission_anchor_digest+exact_v4_suite_binding_digest)+not_execution_cut_height\x00\
output_kem_construction_witness:sender_local_unexported_fips203_encapsulation_seed_bound_to_exact_capsule+exact_owner_bound_recipient_record_digest_from_record_log+requires_consuming_prover_boundary_before_the_proof\x00\
source_owner_binding:source_recipient_owner+recipient_record_digest+owner_auth_commitment+ml_kem_768_key+recipient_only_secret\x00\
output_recipient_binding:output_recipient_owner+recipient_record_digest+owner_auth_commitment+ml_kem_768_key+exact_capsule_bytes+no_recipient_only_secret\x00\
anchor_binding:historic_local_finalized_v4_anchor+note_membership+recipient_registry_bundle+recipient_record_log_membership+source_recovery_only\x00\
execution_binding:current_local_finalized_descendant_predecessor+candidate_height=predecessor_height+1+bounded_execution_interval_from_historic_anchor+current_permanent_nullifier_set+current_private_note_log+same_height_requires_exact_anchor+atomic_install_records_the_bound_creation_lineage\x00\
resource_schedule_binding:the_verifier_uses_exact_statement_schedule_digest+the_execution_profile_resolves_the_exact_schedule_from_rules_at_execution_height\x00\
value_binding:unsigned_128_bit_input_equals_outputs_plus_public_fee+explicit_carries+minimum_cell_value_from_exact_bound_resource_schedule\x00\
privacy:no_source_cell_reference_or_leaf_index_or_recipient_record_or_key_or_secret_on_wire\x00\
execution_gate:proof_capability_only+current_nullifier_absence+one_atomic_cut_install\x00\
activation:rules_with_private_transfers\x00";

/// Returns the immutable fingerprint of the TSP-2 relation contract.
pub(crate) fn tsp2_transfer_relation_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_TRANSFER_RELATION_DESCRIPTOR_DOMAIN,
        &[
            TSP2_TRANSFER_RELATION_DESCRIPTOR,
            tsp2_capsule_descriptor_digest().as_bytes(),
            tsp2_note_opening_descriptor_digest().as_bytes(),
            tsp2_transfer_identity_descriptor_digest().as_bytes(),
            tsp2_recipient_record_log_descriptor_digest().as_bytes(),
            tsp2_recipient_registry_bundle_descriptor_digest().as_bytes(),
        ],
    )
}

/// Same-position public context for one confidential output.
///
/// This carrier has no serialization and holds no recipient record, capsule bytes, note opening, or
/// secret. A prover combines it only with its private witness and proves that statement
/// position is bound.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Tsp2OutputContext {
    output_index: u8,
    note_id: Hash384,
    note_commitment: Hash384,
    capsule_digest: Hash384,
}

impl Tsp2OutputContext {
    /// Derives both canonical output contexts from a statement that the enclosing relation context
    /// has already bound to finality and a suite.
    ///
    /// The ordered statement vector is authoritative. Sorting by commitment, capsule digest, or
    /// wallet policy would bind different output fields to the fixed position-derived note
    /// identities and is therefore not supported here.
    fn from_bound_statement(
        statement: &Tsp2PublicTransferStatement,
    ) -> Result<[Self; 2], Tsp2TransferIdentityError> {
        let outputs = statement.outputs();
        let intent_id = statement.intent_id()?;
        let first = outputs[0];
        let second = outputs[1];
        Ok([
            Self {
                output_index: 0,
                note_id: tsp2_note_id(intent_id, 0)?.as_hash384(),
                note_commitment: first.note_commitment(),
                capsule_digest: first.capsule_digest(),
            },
            Self {
                output_index: 1,
                note_id: tsp2_note_id(intent_id, 1)?.as_hash384(),
                note_commitment: second.note_commitment(),
                capsule_digest: second.capsule_digest(),
            },
        ])
    }

    /// Returns the canonical output vector position, which stays public only
    /// as part of the fixed statement order.
    #[cfg(test)]
    pub(crate) const fn output_index(self) -> u8 {
        self.output_index
    }

    /// Returns the non-sender-selected note identifier for this position.
    pub(crate) const fn note_id(self) -> Hash384 {
        self.note_id
    }

    pub(crate) const fn note_commitment(self) -> Hash384 {
        self.note_commitment
    }

    pub(crate) const fn capsule_digest(self) -> Hash384 {
        self.capsule_digest
    }
}

/// One non-serializable, locally authenticated instance of the TSP-2 transfer relation.
///
/// The relation cannot be assembled from an arbitrary statement plus unrelated anchor, suite, or
/// recipient contexts. This constructor is the single boundary that checks all three before it
/// exposes the fixed output positions to a prover.
pub(crate) struct Tsp2TransferRelationContext {
    statement: Tsp2PublicTransferStatement,
    statement_digest: Hash384,
    suite: Tsp2BoundSuiteContext,
    admission_context: Tsp2AdmissionAnchorContext,
    outputs: [Tsp2OutputContext; 2],
}

impl Tsp2TransferRelationContext {
    /// Reconstructs the only acceptable relation instance from locally authenticated finality and a
    /// TSP-2 suite binding that was paired with its generic descriptor.
    pub(crate) fn new(
        statement: Tsp2PublicTransferStatement,
        suite: Tsp2BoundSuiteContext,
        admission_context: Tsp2AdmissionAnchorContext,
    ) -> Result<Self, Tsp2RelationContextError> {
        statement.validate()?;
        statement.require_suite_binding(suite.binding())?;
        statement.require_admission_context(admission_context)?;
        let outputs = Tsp2OutputContext::from_bound_statement(&statement)?;
        Ok(Self {
            statement_digest: statement.digest(),
            statement,
            suite,
            admission_context,
            outputs,
        })
    }

    /// Requires `record` to be the state record of the anchor this relation binds to.
    pub(crate) fn require_admission_predecessor(
        &self,
        record: &Tsp2StateRecord,
    ) -> Result<(), Tsp2RelationContextError> {
        let context = self.admission_context;
        let anchor = context.anchor();
        if record.chain_id() != context.chain_id()
            || record.rules_hash() != context.rules_hash()
            || record.protocol_version() != context.protocol_version()
            || record.height() != anchor.height()
            || record.cut_id() != anchor.cut_id()
            || record.state_root() != anchor.state_root()
            || record.extension() != context.extension()
        {
            return Err(Tsp2RelationContextError::AnchorRecordMismatch);
        }
        Ok(())
    }

    /// Returns the digest a prover must bind as its unique public
    /// instance, never a caller-supplied digest.
    pub(crate) const fn statement_digest(&self) -> Hash384 {
        self.statement_digest
    }

    /// Returns the canonical public statement after its local binding checks have succeeded.
    pub(crate) const fn statement(&self) -> Tsp2PublicTransferStatement {
        self.statement
    }

    /// Returns the TSP-2 suite-to-layout binding selected for this relation instance.
    #[cfg(test)]
    pub(crate) const fn suite_binding(&self) -> Tsp2SuiteBinding {
        self.suite.binding()
    }

    /// Returns the locally finalized anchor context that authenticated every
    /// TSP-2 child root used by this relation.
    pub(crate) const fn admission_context(&self) -> Tsp2AdmissionAnchorContext {
        self.admission_context
    }

    /// Derives the opaque creation lineage for both outputs solely from the locally authenticated
    /// admission context and the bound TSP-2 suite. A caller cannot provide, alter, or select this
    /// value.
    pub(crate) fn creation_lineage(&self) -> Tsp2CreationLineage {
        Tsp2CreationLineage::from_admission_context(self.admission_context, self.suite.binding())
    }

    /// Returns the two statement-order output contexts. They retain no source
    /// coordinate, recipient record, key, capsule bytes, or secret.
    pub(crate) const fn outputs(&self) -> [Tsp2OutputContext; 2] {
        self.outputs
    }

    /// Reconstructs the creation namespace that every output opening must
    /// have used. This is equal to the construction-time context derived from
    /// the same authenticated finality and suite binding.
    pub(crate) fn note_commitment_context(
        &self,
    ) -> Result<Tsp2NoteCommitmentContext, Tsp2RelationContextError> {
        Ok(Tsp2NoteCommitmentContext::from_admission_context(
            self.admission_context,
            self.suite.binding(),
        )?)
    }
}

/// Failure while deriving one internal TSP-2 relation context.
#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2RelationContextError {
    #[error("the state record is not the one of the transfer anchor")]
    AnchorRecordMismatch,
    #[error(transparent)]
    Statement(#[from] Tsp2PublicTransferStatementError),
    #[error(transparent)]
    Identity(#[from] Tsp2TransferIdentityError),
    #[error(transparent)]
    NoteOpening(#[from] Tsp2NoteOpeningError),
}

#[cfg(test)]
mod tests;
