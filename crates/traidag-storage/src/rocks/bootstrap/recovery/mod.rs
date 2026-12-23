use super::bootstrap_continuation_model::ContinuationCut;
use super::bootstrap_stake_sources::{
    StakeReadState, StakeSourceError, read_exit_checkpoint, read_stake_source, stake_read_states,
};
use super::{
    BootstrapContinuationClosure, BootstrapContinuationModel, BootstrapContinuationModelError,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, AnchorChange, AnchorChangeError, AnchorChangeMap, AnchorChangeVisit,
    AnchorClosureSource, AnchorNodeStore, AnchorStateRebuild, AvailabilityQueue,
    AvailabilityQueueError, BootstrapContinuation, CertificateError, ConsensusCutVerifier,
    ConsensusCutVerifierError, ConsensusProfile, CutTransitionProof, DaaControllerStateRecord,
    DaaStateRecordError, DirectBootstrapError, DirectBootstrapSinkError, DirectBootstrapVerifier,
    EpochSnapshotOrigin, EpochState, EpochStateError, FinalizedHead, GenesisDescriptor,
    IncomingHandoffError, QueueEntry, QueueError, RegistrationQueue, RuleSchedule,
    SettlementStateRecord, SettlementStateRecordError, SnapshotSegment, SnapshotSemanticLimits,
    SnapshotStateNodeError, SnapshotStateNodeReader, SnapshotStateNodeSink, SnapshotStateNodes,
    StateSnapshotManifest, TrustedFinalizedCheckpoint, ValidatedSnapshotMetadata,
    ValidatedSnapshotPayload, VoteBody, VotePhase,
    ordered_index::{OrderedIndexError, OrderedIndexNodeReader},
    patricia::{MapError, NodeReader},
    tsp2::chain::{Tsp2ChainState, Tsp2ChainStateError, tsp2_anchor_floor},
    validate_anchor_stake_nodes,
};
use thiserror::Error;

mod continuation;
pub(in crate::rocks) use continuation::*;

/// The nodes of a checked snapshot together with its anchor changes. It takes the nodes of the
/// anchor states rebuilt from those changes, so they are installed with the snapshot.
pub trait SnapshotAnchorNodes: SnapshotStateNodeReader + AnchorNodeStore {
    fn visit_anchor_changes(
        &self,
        visit: &mut AnchorChangeVisit<'_>,
    ) -> Result<(), AnchorChangeError>;
}

impl SnapshotAnchorNodes for SnapshotStateNodes {
    fn visit_anchor_changes(
        &self,
        visit: &mut AnchorChangeVisit<'_>,
    ) -> Result<(), AnchorChangeError> {
        for (key, value) in self.anchor_changes() {
            visit(*key, value)?;
        }
        Ok(())
    }
}

/// Verified inputs for an isolated snapshot recovery store.
#[derive(Debug)]
pub struct VerifiedBootstrapRecovery {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    head: FinalizedHead,
    payload: ValidatedSnapshotPayload,
    /// The anchor states rebuilt from the payload's anchor changes.
    anchors: RebuiltAnchors,
    continuation: BootstrapContinuationModel,
    registration_queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
}

#[derive(Debug, Error)]
pub enum BootstrapRecoveryError {
    #[error("the recovery genesis descriptor does not match the trusted checkpoint")]
    GenesisCheckpoint,
    #[error(transparent)]
    Profile(#[from] ConsensusCutVerifierError),
    #[error(transparent)]
    Direct(#[from] DirectBootstrapError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationModelError),
    #[error(transparent)]
    RegistrationQueue(#[from] QueueError),
    #[error(transparent)]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error("bootstrap snapshot has no registration queue for its committed root")]
    RegistrationQueueRoot,
    #[error("bootstrap snapshot has no availability queue for its committed root")]
    AvailabilityQueueRoot,
    #[error("bootstrap continuation has no certified cut for finalized height {height}")]
    CertifiedCutMissing { height: u64 },
    #[error("bootstrap continuation has no private anchor for finalized height {height}")]
    PrivateAnchorMissing { height: u64 },
    #[error(transparent)]
    Private(#[from] Tsp2ChainStateError),
    #[error("bootstrap continuation certified cut does not match finalized height {height}")]
    CertifiedCutMismatch { height: u64 },
    #[error("bootstrap continuation current cut does not match the trusted checkpoint head")]
    CurrentHeadMismatch,
    #[error("bootstrap continuation has conflicting finalized references at height {height}")]
    FinalizedReferenceConflict { height: u64 },
    #[error("bootstrap continuation has no DAA state for work anchor height {height}")]
    AnchorDaaMissing { height: u64 },
    #[error("bootstrap continuation DAA state does not match work anchor height {height}")]
    AnchorDaaMismatch { height: u64 },
    #[error("bootstrap continuation has no registration record for live block {block_id}")]
    LiveRegistrationMissing { block_id: Hash384 },
    #[error(
        "bootstrap continuation has conflicting registration records for live block {block_id}"
    )]
    LiveRegistrationAmbiguous { block_id: Hash384 },
    #[error("bootstrap continuation registration record does not match live block {block_id}")]
    LiveRegistrationMismatch { block_id: Hash384 },
    #[error("no trusted committee is known for the bootstrap continuation cut at height {height}")]
    CutCommitteeUnknown { height: u64 },
    #[error("the bootstrap continuation cut at height {height} has a bad certificate: {source}")]
    CutCertificate {
        height: u64,
        #[source]
        source: CertificateError,
    },
    #[error(
        "the committee handoff of the bootstrap continuation cut at height {height} is not its own"
    )]
    CutHandoff { height: u64 },
    #[error(
        "the committee handoff of the bootstrap continuation cut at height {height} fails: {source}"
    )]
    CutHandoffProof {
        height: u64,
        #[source]
        source: IncomingHandoffError,
    },
    #[error("a stake payout reading height {height} needs a committee the snapshot does not hold")]
    StakeSourceCommittee { height: u64 },
    #[error(
        "bootstrap continuation has no settlement record for the stake checkpoint at height {height}"
    )]
    SettlementStateMissing { height: u64 },
    #[error(transparent)]
    StakeSource(#[from] StakeSourceError),
    #[error(transparent)]
    SettlementState(#[from] SettlementStateRecordError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
    #[error(transparent)]
    SnapshotNodes(#[from] SnapshotStateNodeError),
    #[error(transparent)]
    DaaState(#[from] DaaStateRecordError),
    #[error(transparent)]
    WorkStateNodes(#[from] tenrai_traidag::SnapshotStateNodeCollectionError),
    #[error(transparent)]
    AnchorChanges(#[from] AnchorChangeError),
}

/// Errors while verifying a bootstrap bundle into a caller-owned node sink.
#[derive(Debug, Error)]
pub enum BootstrapRecoveryStreamError<E: StdError + 'static> {
    #[error(transparent)]
    Recovery(#[from] BootstrapRecoveryError),
    #[error(transparent)]
    Direct(#[from] DirectBootstrapSinkError<E>),
}

/// Parts of a verified recovery stream, ready for an isolated store install.
#[derive(Debug)]
pub struct BootstrapRecoveryStreamParts<S> {
    pub state_nodes: S,
    pub genesis: GenesisDescriptor,
    pub rules: RuleSchedule,
    pub head: FinalizedHead,
    pub metadata: ValidatedSnapshotMetadata,
    pub continuation: BootstrapContinuationModel,
    pub registration_queue: RegistrationQueue,
    pub availability_queue: AvailabilityQueue,
}

/// A verified recovery whose state nodes remain in the caller's bounded sink.
#[derive(Debug)]
pub struct VerifiedBootstrapRecoveryStream<S> {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    head: FinalizedHead,
    metadata: ValidatedSnapshotMetadata,
    state_nodes: S,
    continuation: BootstrapContinuationModel,
    registration_queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
}

impl<S> VerifiedBootstrapRecoveryStream<S> {
    pub const fn genesis(&self) -> GenesisDescriptor {
        self.genesis
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    pub const fn head(&self) -> FinalizedHead {
        self.head
    }

    pub fn metadata(&self) -> &ValidatedSnapshotMetadata {
        &self.metadata
    }

    pub fn state_nodes(&self) -> &S {
        &self.state_nodes
    }

    pub fn continuation(&self) -> &BootstrapContinuationModel {
        &self.continuation
    }

    pub fn registration_queue(&self) -> &RegistrationQueue {
        &self.registration_queue
    }

    pub fn availability_queue(&self) -> &AvailabilityQueue {
        &self.availability_queue
    }

    pub fn into_parts(self) -> BootstrapRecoveryStreamParts<S> {
        BootstrapRecoveryStreamParts {
            state_nodes: self.state_nodes,
            genesis: self.genesis,
            rules: self.rules,
            head: self.head,
            metadata: self.metadata,
            continuation: self.continuation,
            registration_queue: self.registration_queue,
            availability_queue: self.availability_queue,
        }
    }
}

/// Incrementally verifies the snapshot of a trusted head into a caller-owned sink.
pub struct BootstrapRecoveryStreamVerifier<'manifest, 'continuation, S>
where
    S: SnapshotStateNodeSink,
{
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &'manifest StateSnapshotManifest,
    continuation: &'continuation BootstrapContinuation,
    committees: Vec<ActiveCommittee>,
    limits: SnapshotSemanticLimits,
    head: FinalizedHead,
    direct: DirectBootstrapVerifier<'manifest, S>,
}

impl<'manifest, 'continuation, S> BootstrapRecoveryStreamVerifier<'manifest, 'continuation, S>
where
    S: SnapshotStateNodeSink + SnapshotAnchorNodes,
{
    /// Starts a head-bound stream without retaining state nodes in memory. `committees` are
    /// the ones the path to the head proved; with those the snapshot records they check every
    /// certificate the continuation carries.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        rules: RuleSchedule,
        manifest: &'manifest StateSnapshotManifest,
        continuation: &'continuation BootstrapContinuation,
        limits: SnapshotSemanticLimits,
        sink: S,
    ) -> Result<Self, BootstrapRecoveryStreamError<S::Error>> {
        if genesis.genesis_id() != checkpoint.genesis_id() {
            return Err(BootstrapRecoveryError::GenesisCheckpoint.into());
        }
        ConsensusCutVerifier::new(rules, genesis).map_err(BootstrapRecoveryError::Profile)?;
        Ok(Self {
            genesis,
            rules,
            manifest,
            continuation,
            committees: committees.to_vec(),
            limits,
            head: checkpoint.head(),
            direct: DirectBootstrapVerifier::new_with_sink(
                checkpoint, rules, manifest, limits, sink,
            )?,
        })
    }

    /// Accepts the next segment in manifest order.
    pub fn accept_segment(
        mut self,
        segment: &SnapshotSegment,
    ) -> Result<Self, BootstrapRecoveryStreamError<S::Error>> {
        self.direct = self.direct.accept_segment_into_sink(segment)?;
        Ok(self)
    }

    /// Completes verification without materializing the state-node pool.
    pub fn finish(
        self,
    ) -> Result<VerifiedBootstrapRecoveryStream<S>, BootstrapRecoveryStreamError<S::Error>> {
        let (state_nodes, metadata) = self.direct.finish_into_sink()?;
        let started = std::time::Instant::now();
        tracing::info!("checking the anchors, queues and committees the snapshot records");
        let verified = verify_recovery_metadata(
            self.genesis,
            self.rules,
            self.manifest,
            &metadata,
            &state_nodes,
            self.continuation,
            &self.committees,
            self.head,
            self.limits,
        )?;
        tracing::info!(
            "checked the anchors, queues and committees in {}",
            crate::progress::duration_text(started.elapsed())
        );
        Ok(VerifiedBootstrapRecoveryStream {
            genesis: self.genesis,
            rules: self.rules,
            head: self.head,
            metadata,
            state_nodes,
            continuation: verified.continuation,
            registration_queue: verified.registration_queue,
            availability_queue: verified.availability_queue,
        })
    }
}

/// Incrementally verifies the recovery package of a trusted head.
pub(crate) struct BootstrapRecoveryVerifier<'manifest, 'continuation> {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &'manifest StateSnapshotManifest,
    continuation: &'continuation BootstrapContinuation,
    committees: Vec<ActiveCommittee>,
    limits: SnapshotSemanticLimits,
    head: FinalizedHead,
    direct: DirectBootstrapVerifier<'manifest>,
}

impl<'manifest, 'continuation> BootstrapRecoveryVerifier<'manifest, 'continuation> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        rules: RuleSchedule,
        manifest: &'manifest StateSnapshotManifest,
        continuation: &'continuation BootstrapContinuation,
        limits: SnapshotSemanticLimits,
    ) -> Result<Self, BootstrapRecoveryError> {
        if genesis.genesis_id() != checkpoint.genesis_id() {
            return Err(BootstrapRecoveryError::GenesisCheckpoint);
        }
        ConsensusCutVerifier::new(rules, genesis)?;
        Ok(Self {
            genesis,
            rules,
            manifest,
            continuation,
            committees: committees.to_vec(),
            limits,
            head: checkpoint.head(),
            direct: DirectBootstrapVerifier::new(checkpoint, rules, manifest, limits)?,
        })
    }

    /// Accepts the next segment in manifest order.
    pub(crate) fn accept_segment(
        mut self,
        segment: &SnapshotSegment,
    ) -> Result<Self, BootstrapRecoveryError> {
        self.direct = self.direct.accept_segment(segment)?;
        Ok(self)
    }

    pub(crate) fn finish(self) -> Result<VerifiedBootstrapRecovery, BootstrapRecoveryError> {
        let payload = self.direct.finish()?;
        VerifiedBootstrapRecovery::finish_from_payload(
            self.genesis,
            self.rules,
            self.manifest,
            self.continuation,
            &self.committees,
            self.head,
            payload,
            self.limits,
        )
    }
}

impl VerifiedBootstrapRecovery {
    /// Starts head-bound verification before snapshot segments are read.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin<'manifest, 'continuation>(
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        rules: RuleSchedule,
        manifest: &'manifest StateSnapshotManifest,
        continuation: &'continuation BootstrapContinuation,
        limits: SnapshotSemanticLimits,
    ) -> Result<BootstrapRecoveryVerifier<'manifest, 'continuation>, BootstrapRecoveryError> {
        BootstrapRecoveryVerifier::new(
            genesis,
            checkpoint,
            committees,
            rules,
            manifest,
            continuation,
            limits,
        )
    }

    /// Verifies an import package without changing a local store.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        genesis: GenesisDescriptor,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
        continuation: &BootstrapContinuation,
        segments: &[SnapshotSegment],
        limits: SnapshotSemanticLimits,
    ) -> Result<Self, BootstrapRecoveryError> {
        let mut verifier = Self::begin(
            genesis,
            checkpoint,
            committees,
            rules,
            manifest,
            continuation,
            limits,
        )?;
        for segment in segments {
            verifier = verifier.accept_segment(segment)?;
        }
        verifier.finish()
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_from_payload(
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
        continuation: &BootstrapContinuation,
        committees: &[ActiveCommittee],
        head: FinalizedHead,
        payload: ValidatedSnapshotPayload,
        limits: SnapshotSemanticLimits,
    ) -> Result<Self, BootstrapRecoveryError> {
        let nodes = SnapshotStateNodes::new(
            payload
                .state_nodes()
                .iter()
                .map(|(key, value)| (*key, value.clone())),
            limits.state_nodes(),
        )?
        .with_anchor_changes(payload.anchor_changes().to_vec());
        let verified = verify_recovery_metadata(
            genesis,
            rules,
            manifest,
            payload.metadata(),
            &nodes,
            continuation,
            committees,
            head,
            limits,
        )?;
        Ok(Self {
            genesis,
            rules,
            head,
            payload,
            anchors: RebuiltAnchors {
                nodes: nodes.take_anchor_nodes(),
                released: nodes.take_anchor_released(),
            },
            continuation: verified.continuation,
            registration_queue: verified.registration_queue,
            availability_queue: verified.availability_queue,
        })
    }

    pub fn payload(&self) -> &ValidatedSnapshotPayload {
        &self.payload
    }

    /// The anchor states the recovery rebuilt; the install writes them with the payload's own.
    pub(in crate::rocks) fn anchors(&self) -> &RebuiltAnchors {
        &self.anchors
    }

    pub const fn genesis(&self) -> GenesisDescriptor {
        self.genesis
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    pub const fn head(&self) -> FinalizedHead {
        self.head
    }

    pub fn continuation(&self) -> &BootstrapContinuationModel {
        &self.continuation
    }

    pub fn registration_queue(&self) -> &RegistrationQueue {
        &self.registration_queue
    }

    pub fn availability_queue(&self) -> &AvailabilityQueue {
        &self.availability_queue
    }
}

#[derive(Debug)]
struct VerifiedRecoveryMetadata {
    continuation: BootstrapContinuationModel,
    registration_queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
}

#[allow(clippy::too_many_arguments)]
fn verify_recovery_metadata<R: SnapshotAnchorNodes>(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    metadata: &ValidatedSnapshotMetadata,
    nodes: &R,
    continuation: &BootstrapContinuation,
    committees: &[ActiveCommittee],
    head: FinalizedHead,
    limits: SnapshotSemanticLimits,
) -> Result<VerifiedRecoveryMetadata, BootstrapRecoveryError> {
    let continuation =
        BootstrapContinuationModel::parse(continuation, rules, limits.state_nodes())?;
    let (registration_queue, availability_queue) = snapshot_queues_from_metadata(metadata, rules)?;
    continuation
        .require_live_work_artifacts(registration_queue.entries(), availability_queue.entries())?;
    require_snapshot_closure_from_source(
        genesis,
        rules,
        manifest,
        metadata,
        nodes,
        &continuation,
        &registration_queue,
        &availability_queue,
        limits.state_nodes(),
    )?;
    if head.height() != 0 {
        let current = continuation.certified_cuts().get(&head.cut_id()).ok_or(
            BootstrapRecoveryError::CertifiedCutMissing {
                height: head.height(),
            },
        )?;
        if FinalizedHead::from_candidate(current.candidate()) != head {
            return Err(BootstrapRecoveryError::CurrentHeadMismatch);
        }
    }
    require_continuation_certificates(metadata, committees, &continuation, rules)?;
    Ok(VerifiedRecoveryMetadata {
        continuation,
        registration_queue,
        availability_queue,
    })
}

#[cfg(test)]
mod tests;
