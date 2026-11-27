//! The capsule-bound private effects of a transfer. The staged state is append-only: output notes
//! and their recovery commitments advance together, a spend publishes only its nullifier.

use std::collections::BTreeSet;

use super::capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule, Tsp2CapsuleContext, Tsp2CapsuleError};
use super::private_note_log::{TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES, Tsp2PrivateNoteLogEntry};
use super::relation::{Tsp2RelationContextError, Tsp2TransferRelationContext};
use super::resource::{
    Tsp2FeeDistribution, Tsp2ResourceSchedule, Tsp2ResourceScheduleError, Tsp2ResourceUsage,
};
use super::{
    Tsp2CreationLineage, Tsp2NoteNullifier, Tsp2NullifierSet, Tsp2NullifierSetError,
    Tsp2NullifierSetNodeReader, Tsp2NullifierSetOverlayLimits, Tsp2NullifierSetUpdate,
    Tsp2PrivateNoteLogError, Tsp2PublicTransferStatementError, Tsp2StateRecord,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub(crate) mod verification;

const TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT: usize = 2;
const TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT: usize = 2;
/// Each retained recovery item needs both the public encrypted capsule and
/// the canonical opaque note-log entry. Tree branch overhead is separately
/// represented by `note_appends`, so it is not double-counted here.
pub(crate) const TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE: u64 =
    (TSP2_CAPSULE_BYTES as u64) + (TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES as u64);

/// Opaque evidence that the verifier accepted one TSP-2 statement.
///
/// The only minting path is [`VerifiedTsp2Proof::verify`] in `transition/verification.rs`: it
/// verifies the locally parsed artifact against the statement of a locally authenticated verifier
/// instance, so arbitrary callers cannot mint an execution capability from a digest or resource
/// vector alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedTsp2Proof {
    statement_digest: Hash384,
    resource_usage: Option<VerifiedTsp2ResourceUsage>,
}

/// Opaque verifier-authenticated resource vector for one statement and resource schedule.
///
/// It is created only beside the proof capability. A caller can choose neither a different
/// statement nor a cheaper resource vector after a verifier has accepted the transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VerifiedTsp2ResourceUsage {
    statement_digest: Hash384,
    schedule_digest: Hash384,
    usage: Tsp2ResourceUsage,
}

impl VerifiedTsp2Proof {
    fn binds(self, relation: &Tsp2TransferRelationContext) -> bool {
        self.statement_digest == relation.statement_digest()
    }

    /// Test-only stand-in for the verifier boundary.
    ///
    /// Production has no constructor that accepts a caller supplied resource vector:
    /// [`Self::verify`] derives every resource from the locally parsed artifact and the pinned
    /// profile, and mints only after the proof verified for the instance's statement.
    #[cfg(test)]
    pub(crate) fn for_schedule_tests(
        relation: &Tsp2TransferRelationContext,
        schedule: Tsp2ResourceSchedule,
        resource_usage: Tsp2ResourceUsage,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        let statement_digest = relation.statement_digest();
        if relation.statement().resource_schedule_digest() != schedule.digest() {
            return Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch);
        }
        Ok(Self {
            statement_digest,
            resource_usage: Some(VerifiedTsp2ResourceUsage {
                statement_digest,
                schedule_digest: schedule.digest(),
                usage: resource_usage,
            }),
        })
    }

    #[cfg(test)]
    fn for_tests(relation: &Tsp2TransferRelationContext) -> Self {
        Self {
            statement_digest: relation.statement_digest(),
            resource_usage: None,
        }
    }
}

/// A proof capability paired with the one relation it was verified against.
///
/// The relation is borrowed so this preparation never copies a
/// witness, proof, recipient key, capsule, or secret. The only production
/// constructor consumes the opaque proof capability, which cannot be minted
/// from a public digest by outside code.
#[derive(Clone, Copy)]
pub(crate) struct Tsp2VerifiedTransfer<'a> {
    verified_proof: VerifiedTsp2Proof,
    relation: &'a Tsp2TransferRelationContext,
}

impl<'a> Tsp2VerifiedTransfer<'a> {
    pub(crate) fn new(
        verified_proof: VerifiedTsp2Proof,
        relation: &'a Tsp2TransferRelationContext,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        if !verified_proof.binds(relation) {
            return Err(Tsp2PreparedBatchError::VerifiedProofBindingMismatch);
        }
        Ok(Self {
            verified_proof,
            relation,
        })
    }

    fn statement_digest(self) -> Hash384 {
        self.relation.statement_digest()
    }

    fn relation(self) -> &'a Tsp2TransferRelationContext {
        self.relation
    }

    fn require_bound(self) -> Result<(), Tsp2PreparedBatchError> {
        if !self.verified_proof.binds(self.relation) {
            return Err(Tsp2PreparedBatchError::VerifiedProofBindingMismatch);
        }
        Ok(())
    }

    /// Binds the two public recipient capsules to this verified transfer. A storage installer must
    /// consume the resulting bundle in the same durable batch as this transfer's note-log append.
    ///
    /// This checks capsule syntax and digest binding only. The proof must establish the
    /// ML-KEM/KDF/AEAD/plaintext relation for these same bytes before it can mint
    /// `VerifiedTsp2Proof`.
    pub(crate) fn bind_output_capsules(
        self,
        capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    ) -> Result<Tsp2VerifiedTransferWithOutputCapsules<'a>, Tsp2PreparedBatchError> {
        Tsp2VerifiedTransferWithOutputCapsules::new(self, capsules)
    }
}

/// Raw capsules accompanying one already verified TSP-2 transfer.
///
/// The type has no public serializer, `Debug`, or independent constructor so callers cannot
/// substitute arbitrary capsule bytes after the relation and proof capability have been paired.
/// Capsules are encrypted public chain data; keeping them opaque here avoids accidental logging.
pub(crate) struct Tsp2VerifiedTransferWithOutputCapsules<'a> {
    transfer: Tsp2VerifiedTransfer<'a>,
    capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
}

impl<'a> Tsp2VerifiedTransferWithOutputCapsules<'a> {
    fn new(
        transfer: Tsp2VerifiedTransfer<'a>,
        capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    ) -> Result<Self, Tsp2PreparedBatchError> {
        let bound = Self { transfer, capsules };
        bound.require_bound()?;
        Ok(bound)
    }

    fn statement_digest(&self) -> Hash384 {
        self.transfer.statement_digest()
    }

    fn relation(&self) -> &'a Tsp2TransferRelationContext {
        self.transfer.relation()
    }

    fn require_bound(&self) -> Result<(), Tsp2PreparedBatchError> {
        self.transfer.require_bound()?;
        self.require_capsule_bindings()
    }

    fn require_capsule_bindings(&self) -> Result<(), Tsp2PreparedBatchError> {
        let relation = self.relation();
        let creation_context = relation.note_commitment_context()?;
        for (output_index, (output, capsule)) in relation
            .outputs()
            .into_iter()
            .zip(self.capsules.iter())
            .enumerate()
        {
            let capsule_context =
                Tsp2CapsuleContext::new(creation_context, output.note_commitment())?;
            if capsule.digest(capsule_context)? != output.capsule_digest() {
                return Err(Tsp2PreparedBatchError::OutputCapsuleDigestMismatch {
                    output_index: u8::try_from(output_index)
                        .expect("fixed TSP-2 output count fits a u8"),
                });
            }
        }
        Ok(())
    }

    fn capsule_at(&self, output_index: usize) -> &Tsp2Capsule {
        &self.capsules[output_index]
    }

    /// Carries the verifier-minted resource vector into the schedule-bound
    /// path; a transfer verified without one has no implicit resource schedule.
    pub(crate) fn bind_scheduled_resources(
        self,
    ) -> Result<Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'a>, Tsp2PreparedBatchError>
    {
        Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules::new(self)
    }
}

/// A verified TSP-2 transfer whose resource vector came from the verifier, not from the preparing
/// caller.
///
/// This is still a carrier. It has no public constructor, so it cannot turn a caller-selected
/// resource vector into a proof-backed execution capability.
pub(crate) struct Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'a> {
    transfer: Tsp2VerifiedTransferWithOutputCapsules<'a>,
    schedule_digest: Hash384,
    resource_usage: Tsp2ResourceUsage,
}

impl<'a> Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'a> {
    fn new(
        transfer: Tsp2VerifiedTransferWithOutputCapsules<'a>,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        transfer.require_bound()?;
        let resource = transfer
            .transfer
            .verified_proof
            .resource_usage
            .ok_or(Tsp2PreparedBatchError::MissingVerifiedResourceUsage)?;
        if resource.statement_digest != transfer.statement_digest() {
            return Err(Tsp2PreparedBatchError::ResourceUsageStatementBindingMismatch);
        }
        if resource.schedule_digest != transfer.relation().statement().resource_schedule_digest() {
            return Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch);
        }
        Ok(Self {
            transfer,
            schedule_digest: resource.schedule_digest,
            resource_usage: resource.usage,
        })
    }

    fn statement_digest(&self) -> Hash384 {
        self.transfer.statement_digest()
    }

    fn require_bound(&self) -> Result<(), Tsp2PreparedBatchError> {
        self.transfer.require_bound()?;
        let resource = self
            .transfer
            .transfer
            .verified_proof
            .resource_usage
            .ok_or(Tsp2PreparedBatchError::MissingVerifiedResourceUsage)?;
        if resource.schedule_digest
            != self
                .transfer
                .relation()
                .statement()
                .resource_schedule_digest()
        {
            return Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch);
        }
        if resource.statement_digest != self.statement_digest()
            || resource.schedule_digest != self.schedule_digest
            || resource.usage != self.resource_usage
        {
            return Err(Tsp2PreparedBatchError::ResourceUsageStatementBindingMismatch);
        }
        Ok(())
    }

    fn require_schedule(
        &self,
        schedule: Tsp2ResourceSchedule,
    ) -> Result<(), Tsp2PreparedBatchError> {
        self.require_bound()?;
        if self.schedule_digest != schedule.digest() {
            return Err(Tsp2PreparedBatchError::ResourceScheduleBindingMismatch);
        }
        Ok(())
    }

    pub(crate) fn resource_usage(&self) -> Tsp2ResourceUsage {
        self.resource_usage
    }
}

/// Explicit caller-provided resource limits for one batch.
///
/// A scheduled profile must eventually commit separate, measured resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2PreparedBatchLimits {
    max_transfers: u16,
    nullifier_limits: Tsp2NullifierSetOverlayLimits,
    /// Bounds only raw encrypted capsule retention. Canonical note-log entry
    /// storage is charged through the schedule-bound recovery-byte vector.
    max_retained_capsule_bytes: u64,
}

impl Tsp2PreparedBatchLimits {
    pub(crate) fn new(
        max_transfers: u16,
        nullifier_limits: Tsp2NullifierSetOverlayLimits,
        max_retained_capsule_bytes: u64,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        if max_transfers == 0 {
            return Err(Tsp2PreparedBatchError::ZeroTransferLimit);
        }
        if max_retained_capsule_bytes == 0 {
            return Err(Tsp2PreparedBatchError::ZeroRetainedCapsuleByteLimit);
        }
        Ok(Self {
            max_transfers,
            nullifier_limits,
            max_retained_capsule_bytes,
        })
    }

    pub(crate) const fn max_transfers(self) -> u16 {
        self.max_transfers
    }

    pub(crate) const fn nullifier_limits(self) -> Tsp2NullifierSetOverlayLimits {
        self.nullifier_limits
    }

    pub(crate) const fn max_retained_capsule_bytes(self) -> u64 {
        self.max_retained_capsule_bytes
    }
}

/// One output of a prepared batch, with the capsule it retains.
pub(crate) struct Tsp2PreparedOutput {
    note_commitment: Hash384,
    capsule_digest: Hash384,
    creation_lineage: Tsp2CreationLineage,
    capsule: Tsp2Capsule,
}

impl Tsp2PreparedOutput {
    pub(crate) const fn note_commitment(&self) -> Hash384 {
        self.note_commitment
    }

    pub(crate) const fn capsule_digest(&self) -> Hash384 {
        self.capsule_digest
    }

    pub(crate) const fn capsule(&self) -> &Tsp2Capsule {
        &self.capsule
    }

    /// The note-log entry this output appends.
    pub(crate) fn entry(&self) -> Result<Tsp2PrivateNoteLogEntry, Tsp2PreparedBatchError> {
        Ok(Tsp2PrivateNoteLogEntry::new(
            self.note_commitment,
            self.capsule_digest,
            self.creation_lineage,
        )?)
    }
}

/// Requires the fixed counts of one transfer in its verifier-derived resource vector.
fn require_intrinsic_resource_usage(
    usage: Tsp2ResourceUsage,
) -> Result<(), Tsp2PreparedBatchError> {
    let expected_nullifiers = u64::try_from(TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT)
        .expect("fixed TSP-2 nullifier count fits a u64");
    if usage.nullifiers() != expected_nullifiers {
        return Err(Tsp2PreparedBatchError::IntrinsicResourceCountMismatch {
            resource: "nullifiers",
            expected: expected_nullifiers,
            received: usage.nullifiers(),
        });
    }
    let expected_note_appends = u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT)
        .expect("fixed TSP-2 output count fits a u64");
    if usage.note_appends() != expected_note_appends {
        return Err(Tsp2PreparedBatchError::IntrinsicResourceCountMismatch {
            resource: "note appends",
            expected: expected_note_appends,
            received: usage.note_appends(),
        });
    }
    let expected_recovery_bytes = expected_note_appends
        .checked_mul(TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE)
        .expect("fixed TSP-2 recovery bytes fit a u64");
    if usage.recovery_bytes() != expected_recovery_bytes {
        return Err(Tsp2PreparedBatchError::IntrinsicResourceCountMismatch {
            resource: "recovery bytes",
            expected: expected_recovery_bytes,
            received: usage.recovery_bytes(),
        });
    }
    Ok(())
}

/// The verified transfers of one cut, checked against each other and their predecessor: their
/// canonical order, their outputs and the nullifiers they publish.
pub(crate) struct PreparedTsp2PrivateBatch {
    ordered_statement_digests: Vec<Hash384>,
    ordered_outputs: Vec<Tsp2PreparedOutput>,
    nullifiers: Vec<Tsp2NoteNullifier>,
    nullifier_update: Tsp2NullifierSetUpdate,
    fee_distribution: Tsp2FeeDistribution,
}

impl PreparedTsp2PrivateBatch {
    /// Stages transfers without their resource schedule, for tests of the batch rules alone.
    #[cfg(test)]
    pub(crate) fn prepare<R: Tsp2NullifierSetNodeReader>(
        transfers: &[Tsp2VerifiedTransferWithOutputCapsules<'_>],
        predecessor: &Tsp2StateRecord,
        reader: &R,
        limits: Tsp2PreparedBatchLimits,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        let transfer_refs = transfers.iter().collect::<Vec<_>>();
        Self::prepare_inner(&transfer_refs, predecessor, reader, limits)
    }

    /// Stages one batch under the resource schedule of its cut: every resource vector comes from
    /// the verifier, and each transfer pays at least the fee its vector costs.
    pub(crate) fn prepare_schedule_bound<R: Tsp2NullifierSetNodeReader>(
        transfers: &[Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'_>],
        predecessor: &Tsp2StateRecord,
        reader: &R,
        staging_limits: Tsp2PreparedBatchLimits,
        schedule: Tsp2ResourceSchedule,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        if transfers.is_empty() {
            return Err(Tsp2PreparedBatchError::EmptyBatch);
        }
        schedule.validate()?;
        let mut aggregate_usage = Tsp2ResourceUsage::new(0, 0, 0, 0, 0, 0, 0, 0);
        for transfer in transfers {
            transfer.require_bound()?;
            transfer.require_schedule(schedule)?;
            let usage = transfer.resource_usage();
            require_intrinsic_resource_usage(usage)?;
            aggregate_usage = schedule.add_to_cut_usage(aggregate_usage, usage)?;
            let required = schedule.quote_transfer_fee(usage)?.private_fee_atoms();
            let received = transfer.transfer.relation().statement().public_fee_atoms();
            if received < required {
                return Err(Tsp2PreparedBatchError::ResourceFeeBelowScheduleMinimum {
                    required,
                    received,
                });
            }
        }
        let transfer_refs = transfers
            .iter()
            .map(|transfer| &transfer.transfer)
            .collect::<Vec<_>>();
        Self::prepare_inner(&transfer_refs, predecessor, reader, staging_limits)
    }

    fn prepare_inner<R: Tsp2NullifierSetNodeReader>(
        transfers: &[&Tsp2VerifiedTransferWithOutputCapsules<'_>],
        predecessor: &Tsp2StateRecord,
        reader: &R,
        limits: Tsp2PreparedBatchLimits,
    ) -> Result<Self, Tsp2PreparedBatchError> {
        if transfers.is_empty() {
            return Err(Tsp2PreparedBatchError::EmptyBatch);
        }
        if transfers.len() > usize::from(limits.max_transfers()) {
            return Err(Tsp2PreparedBatchError::TransferLimitExceeded {
                transfers: transfers.len(),
                maximum: limits.max_transfers(),
            });
        }
        let required_nullifier_changes = transfers
            .len()
            .checked_mul(TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT)
            .ok_or(Tsp2PreparedBatchError::TransferCountOverflow)?;
        if limits.nullifier_limits().max_changes < required_nullifier_changes {
            return Err(Tsp2PreparedBatchError::NullifierChangeLimitTooLow);
        }
        let required_output_count = transfers
            .len()
            .checked_mul(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT)
            .ok_or(Tsp2PreparedBatchError::TransferCountOverflow)?;
        let required_retained_capsule_bytes = u64::try_from(required_output_count)
            .map_err(|_| Tsp2PreparedBatchError::RetainedCapsuleBytesOverflow)?
            .checked_mul(
                u64::try_from(super::capsule::TSP2_CAPSULE_BYTES)
                    .expect("capsule byte count fits a u64"),
            )
            .ok_or(Tsp2PreparedBatchError::RetainedCapsuleBytesOverflow)?;
        if required_retained_capsule_bytes > limits.max_retained_capsule_bytes() {
            return Err(Tsp2PreparedBatchError::RetainedCapsuleByteLimitExceeded {
                required: required_retained_capsule_bytes,
                maximum: limits.max_retained_capsule_bytes(),
            });
        }
        let mut ordered = transfers.to_vec();
        ordered.sort_unstable_by_key(|transfer| transfer.statement_digest());

        let mut ordered_statement_digests = Vec::with_capacity(ordered.len());
        let mut ordered_outputs = Vec::with_capacity(required_output_count);
        let mut nullifiers = Vec::with_capacity(required_nullifier_changes);
        let mut seen_nullifiers = BTreeSet::new();
        let mut seen_note_commitments = BTreeSet::new();
        let mut seen_capsule_digests = BTreeSet::new();
        let mut prior_statement_digest = None;

        for &transfer in &ordered {
            transfer.require_bound()?;
            let statement_digest = transfer.statement_digest();
            if prior_statement_digest == Some(statement_digest) {
                return Err(Tsp2PreparedBatchError::DuplicateStatementDigest);
            }
            prior_statement_digest = Some(statement_digest);

            let relation = transfer.relation();
            require_execution_predecessor(relation, predecessor)?;
            let creation_context = relation.note_commitment_context()?;
            let creation_lineage = relation.creation_lineage();
            let statement = relation.statement();
            for nullifier in statement.nullifiers() {
                if !seen_nullifiers.insert(nullifier) {
                    return Err(Tsp2PreparedBatchError::DuplicateNullifier);
                }
                nullifiers.push(nullifier);
            }
            for (output_index, output) in statement.outputs().into_iter().enumerate() {
                if !seen_note_commitments.insert(output.note_commitment()) {
                    return Err(Tsp2PreparedBatchError::DuplicateOutputNoteCommitment);
                }
                if !seen_capsule_digests.insert(output.capsule_digest()) {
                    return Err(Tsp2PreparedBatchError::DuplicateOutputCapsuleDigest);
                }
                let capsule_context =
                    Tsp2CapsuleContext::new(creation_context, output.note_commitment())?;
                let capsule = transfer.capsule_at(output_index);
                if capsule.digest(capsule_context)? != output.capsule_digest() {
                    return Err(Tsp2PreparedBatchError::OutputCapsuleDigestMismatch {
                        output_index: u8::try_from(output_index)
                            .expect("fixed TSP-2 output count fits a u8"),
                    });
                }
                ordered_outputs.push(Tsp2PreparedOutput {
                    note_commitment: output.note_commitment(),
                    capsule_digest: output.capsule_digest(),
                    creation_lineage,
                    capsule: capsule.clone(),
                });
            }
            ordered_statement_digests.push(statement_digest);
        }

        let nullifier_set =
            Tsp2NullifierSet::from_root(predecessor.extension().permanent_nullifier_root());
        let mut nullifier_overlay = nullifier_set.overlay(reader, limits.nullifier_limits())?;
        for nullifier in &nullifiers {
            nullifier_overlay.insert(*nullifier)?;
        }
        let nullifier_update = nullifier_overlay.finish()?;
        let fee_distribution =
            Tsp2FeeDistribution::checked_aggregate_ordered_effective_envelope_fees(
                ordered
                    .iter()
                    .map(|transfer| transfer.relation().statement().public_fee_atoms()),
            )?;
        Ok(Self {
            ordered_statement_digests,
            ordered_outputs,
            nullifiers,
            nullifier_update,
            fee_distribution,
        })
    }

    /// The statements in execution order: sorted by their canonical digest.
    pub(crate) fn ordered_statement_digests(&self) -> &[Hash384] {
        &self.ordered_statement_digests
    }

    /// The outputs in the order the cut appends them.
    pub(crate) fn ordered_outputs(&self) -> impl ExactSizeIterator<Item = &Tsp2PreparedOutput> {
        self.ordered_outputs.iter()
    }

    /// The nullifiers the batch publishes, in the order of its transfers.
    pub(crate) fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        &self.nullifiers
    }

    pub(crate) const fn nullifier_update(&self) -> &Tsp2NullifierSetUpdate {
        &self.nullifier_update
    }

    /// Each public fee split on its own, then summed: odd fees round per transfer.
    pub(crate) const fn fee_distribution(&self) -> Tsp2FeeDistribution {
        self.fee_distribution
    }
}

fn require_execution_predecessor(
    relation: &Tsp2TransferRelationContext,
    predecessor: &Tsp2StateRecord,
) -> Result<(), Tsp2PreparedBatchError> {
    let statement = relation.statement();
    if predecessor.chain_id() != statement.chain_id() {
        return Err(Tsp2PreparedBatchError::ExecutionPredecessorChainIdMismatch);
    }
    if predecessor.rules_hash() != statement.rules_hash() {
        return Err(Tsp2PreparedBatchError::ExecutionPredecessorRulesHashMismatch);
    }
    if predecessor.protocol_version() != statement.protocol_version() {
        return Err(Tsp2PreparedBatchError::ExecutionPredecessorProtocolVersionMismatch);
    }

    let candidate_height = predecessor
        .height()
        .checked_add(1)
        .ok_or(Tsp2PreparedBatchError::ExecutionHeightOverflow)?;
    statement.require_execution_height(candidate_height)?;

    let admission_context = relation.admission_context();
    let anchor = admission_context.anchor();
    if predecessor.height() == anchor.height()
        && (predecessor.cut_id() != anchor.cut_id()
            || predecessor.state_root() != anchor.state_root()
            || predecessor.extension() != admission_context.extension())
    {
        return Err(Tsp2PreparedBatchError::ExecutionPredecessorAnchorMismatch);
    }
    Ok(())
}

/// Failure while deterministically staging one TSP-2 cut-wide batch.
#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2PreparedBatchError {
    #[error("a TSP-2 batch must contain at least one transfer")]
    EmptyBatch,
    #[error("a TSP-2 batch requires a nonzero transfer limit")]
    ZeroTransferLimit,
    #[error("a TSP-2 batch requires a nonzero retained-capsule byte limit")]
    ZeroRetainedCapsuleByteLimit,
    #[error("a TSP-2 batch has {transfers} transfers, above its limit of {maximum}")]
    TransferLimitExceeded { transfers: usize, maximum: u16 },
    #[error("a TSP-2 batch transfer count overflowed its fixed accounting")]
    TransferCountOverflow,
    #[error("the batch retained-capsule byte accounting overflowed")]
    RetainedCapsuleBytesOverflow,
    #[error("the batch needs {required} retained capsule bytes, above {maximum}")]
    RetainedCapsuleByteLimitExceeded { required: u64, maximum: u64 },
    #[error("the nullifier overlay cannot stage every batch input")]
    NullifierChangeLimitTooLow,
    #[error("the verified TSP-2 proof capability is not bound to its relation")]
    VerifiedProofBindingMismatch,
    #[error("the verified TSP-2 proof carries no verifier-authenticated resource vector")]
    MissingVerifiedResourceUsage,
    #[error("the verifier-authenticated resource vector is bound to another statement")]
    ResourceUsageStatementBindingMismatch,
    #[error("the batch resource schedule differs from the schedule of its statements")]
    ResourceScheduleBindingMismatch,
    #[error("a transfer pays {received} atoms, below the {required} atoms its resources cost")]
    ResourceFeeBelowScheduleMinimum { required: u128, received: u128 },
    #[error("a transfer declares {received} {resource}, not the fixed {expected}")]
    IntrinsicResourceCountMismatch {
        resource: &'static str,
        expected: u64,
        received: u64,
    },
    #[error("the batch repeats one canonical statement")]
    DuplicateStatementDigest,
    #[error("the batch repeats one nullifier")]
    DuplicateNullifier,
    #[error("the batch repeats one output note commitment")]
    DuplicateOutputNoteCommitment,
    #[error("the batch repeats one output capsule digest")]
    DuplicateOutputCapsuleDigest,
    #[error("the output capsule at position {output_index} has another digest")]
    OutputCapsuleDigestMismatch { output_index: u8 },
    #[error("the execution predecessor height cannot advance to a candidate cut height")]
    ExecutionHeightOverflow,
    #[error("the execution predecessor uses another chain ID")]
    ExecutionPredecessorChainIdMismatch,
    #[error("the execution predecessor uses another rules hash")]
    ExecutionPredecessorRulesHashMismatch,
    #[error("the execution predecessor uses another protocol version")]
    ExecutionPredecessorProtocolVersionMismatch,
    #[error("the execution predecessor at the admission height does not match its exact anchor")]
    ExecutionPredecessorAnchorMismatch,
    #[error(transparent)]
    NullifierSet(#[from] Tsp2NullifierSetError),
    #[error(transparent)]
    PrivateNoteLog(#[from] Tsp2PrivateNoteLogError),
    #[error(transparent)]
    Relation(#[from] Tsp2RelationContextError),
    #[error(transparent)]
    Statement(#[from] Tsp2PublicTransferStatementError),
    #[error(transparent)]
    Capsule(#[from] Tsp2CapsuleError),
    #[error(transparent)]
    ResourceSchedule(#[from] Tsp2ResourceScheduleError),
}

#[cfg(test)]
mod tests;
