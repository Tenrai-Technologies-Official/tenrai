//! Bind the verifier's statement digest to an authenticated predecessor and
//! resource schedule. This value contains no witness or proof verdict.

use super::{
    Tsp2StateRecord,
    relation::{Tsp2RelationContextError, Tsp2TransferRelationContext},
    resource::{Tsp2ResourceSchedule, Tsp2ResourceScheduleError},
};
use tenrai_primitives::Hash384;
#[cfg(test)]
use tenrai_primitives::sha384_domain_hash;
use thiserror::Error;

/// Domain for the immutable verifier-instance grammar fingerprint.
#[cfg(test)]
pub(crate) const TSP2_VERIFIER_INSTANCE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_VERIFIER_INSTANCE_DESCRIPTOR_V1";

/// Public binding consumed by a TSP-2 verifier.
///
/// Every field is fixed-width and included independently even when it is also covered by a parent
/// record. The redundancy makes a backend's public-input contract reviewable without
/// giving it a weaker substitute for the authenticated predecessor.
#[cfg(test)]
pub(crate) const TSP2_VERIFIER_INSTANCE_DESCRIPTOR: &[u8] = b"TSP2-V4-VERIFIER-INSTANCE-DESCRIPTOR\x00\
instance_version:u16be=1\x00\
instance_domain:TRAI_TSP2_V4_VERIFIER_INSTANCE_V1\x00\
binding:instance_descriptor_digest+exact_transfer_relation_descriptor_digest\x00\
statement:canonical_v4_public_transfer_statement_bytes+statement_digest\x00\
suite:canonical_v4_suite_binding_bytes+suite_binding_digest\x00\
schedule:canonical_v4_resource_schedule_bytes+resource_schedule_digest+statement_schedule_digest_must_match\x00\
predecessor:entire_authenticated_canonical_v4_state_record_bytes+chain_id+rules_hash+protocol_version+height+cut_id+state_root\x00\
extension:canonical_v4_extension_bytes+extension_root+private_note_log_state_root+permanent_nullifier_root+inbox_root+recipient_registry_bundle_root+compute_root\x00\
note_log:canonical_v4_note_log_state_bytes+state_commitment+cursor\x00\
activation:rules_with_private_transfers\x00";

/// Returns the immutable grammar fingerprint for a TSP-2 verifier instance.
#[cfg(test)]
pub(crate) fn tsp2_verifier_instance_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_VERIFIER_INSTANCE_DESCRIPTOR_DOMAIN,
        &[TSP2_VERIFIER_INSTANCE_DESCRIPTOR],
    )
}

/// A locally authenticated, non-serializable public instance for proof verifier.
pub(crate) struct Tsp2VerifierInstance {
    relation: Tsp2TransferRelationContext,
    schedule: Tsp2ResourceSchedule,
}

impl Tsp2VerifierInstance {
    /// Constructs the sole accepted public input from locally authenticated
    /// relation and predecessor contexts.
    pub(crate) fn new(
        relation: Tsp2TransferRelationContext,
        predecessor: Tsp2StateRecord,
        schedule: Tsp2ResourceSchedule,
    ) -> Result<Self, Tsp2VerifierInstanceError> {
        schedule.validate()?;
        relation.require_admission_predecessor(&predecessor)?;
        if relation.statement().resource_schedule_digest() != schedule.digest() {
            return Err(Tsp2VerifierInstanceError::ResourceScheduleBindingMismatch);
        }

        Ok(Self { relation, schedule })
    }

    /// Digest of the authenticated statement that the circuit
    /// exposes as its public claim. It must not be taken from the proof.
    pub(crate) const fn statement_digest(&self) -> Hash384 {
        self.relation.statement_digest()
    }

    /// The authenticated relation whose statement digest is the proof's claim.
    pub(crate) const fn relation(&self) -> &Tsp2TransferRelationContext {
        &self.relation
    }

    /// The resource schedule the statement binds; it bounds the transfer
    /// before any proof work.
    pub(crate) const fn schedule(&self) -> Tsp2ResourceSchedule {
        self.schedule
    }
}

/// Fail-closed failures while deriving the verifier input.
#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2VerifierInstanceError {
    #[error(transparent)]
    Relation(#[from] Tsp2RelationContextError),
    #[error(transparent)]
    ResourceSchedule(#[from] Tsp2ResourceScheduleError),
    #[error("the TSP-2 statement does not bind the exact verifier-instance resource schedule")]
    ResourceScheduleBindingMismatch,
}

#[cfg(test)]
mod tests;
