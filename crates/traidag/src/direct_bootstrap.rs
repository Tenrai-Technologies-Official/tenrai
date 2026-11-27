use crate::{
    FinalizedHead, RuleSchedule, SnapshotAnchorHeader, SnapshotAnchorHeaderError,
    SnapshotPayloadSinkError, SnapshotPayloadSinkVerifier, SnapshotSegment, SnapshotSemanticError,
    SnapshotSemanticLimits, SnapshotStateNodeError, SnapshotStateNodeSink, SnapshotStateNodes,
    StateSnapshotManifest, TrustedFinalizedCheckpoint, ValidatedSnapshotMetadata,
    ValidatedSnapshotPayload,
};
use std::error::Error as StdError;
use thiserror::Error;

/// Mismatch between a downloaded snapshot and its trusted target head.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotTargetError {
    #[error("the snapshot belongs to another genesis than the trusted head")]
    Genesis,
    #[error(transparent)]
    Anchor(#[from] SnapshotAnchorHeaderError),
    #[error("the snapshot's committee did not finalize the trusted head")]
    Committee,
}

/// Errors while binding a snapshot to a trusted head.
#[derive(Debug, Error)]
pub enum DirectBootstrapError {
    #[error(transparent)]
    Target(#[from] SnapshotTargetError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotSemanticError),
}

/// Errors while streaming a snapshot into a caller-owned state-node sink.
#[derive(Debug, Error)]
pub enum DirectBootstrapSinkError<E: StdError + 'static> {
    #[error(transparent)]
    Target(#[from] SnapshotTargetError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotPayloadSinkError<E>),
}

/// Verifies the snapshot of a trusted head as its segments arrive. The head comes from a
/// verified bridge or a compiled checkpoint, never from the peer that serves the snapshot.
#[derive(Debug)]
pub struct DirectBootstrapVerifier<'manifest, S = SnapshotStateNodes>
where
    S: SnapshotStateNodeSink,
{
    head: FinalizedHead,
    payload: SnapshotPayloadSinkVerifier<'manifest, S>,
}

impl<'manifest, S> DirectBootstrapVerifier<'manifest, S>
where
    S: SnapshotStateNodeSink,
{
    /// Starts a head-bound verification stream with an isolated node sink.
    pub fn new_with_sink(
        checkpoint: TrustedFinalizedCheckpoint,
        rules: RuleSchedule,
        manifest: &'manifest StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
        sink: S,
    ) -> Result<Self, DirectBootstrapSinkError<S::Error>> {
        require_snapshot_target(checkpoint, manifest)?;
        Ok(Self {
            head: checkpoint.head(),
            payload: SnapshotPayloadSinkVerifier::new(rules, manifest, limits, sink)?,
        })
    }

    /// Accepts the next manifest-described segment.
    pub fn accept_segment_into_sink(
        mut self,
        segment: &SnapshotSegment,
    ) -> Result<Self, DirectBootstrapSinkError<S::Error>> {
        self.payload = self.payload.accept_segment(segment)?;
        Ok(self)
    }

    /// The committee the snapshot records must be the one that finalized the head.
    pub fn finish_into_sink(
        self,
    ) -> Result<(S, ValidatedSnapshotMetadata), DirectBootstrapSinkError<S::Error>> {
        let (sink, metadata) = self.payload.finish()?;
        if metadata.active_committee().validator_set_id() != self.head.validator_set_id() {
            return Err(SnapshotTargetError::Committee.into());
        }
        Ok((sink, metadata))
    }
}

impl<'manifest> DirectBootstrapVerifier<'manifest, SnapshotStateNodes> {
    /// Starts a head-bound verification stream backed by memory.
    pub fn new(
        checkpoint: TrustedFinalizedCheckpoint,
        rules: RuleSchedule,
        manifest: &'manifest StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
    ) -> Result<Self, DirectBootstrapError> {
        Self::new_with_sink(
            checkpoint,
            rules,
            manifest,
            limits,
            SnapshotStateNodes::empty(limits.state_nodes()),
        )
        .map_err(DirectBootstrapError::from)
    }

    /// Accepts the next segment into an in-memory verification stream.
    pub fn accept_segment(self, segment: &SnapshotSegment) -> Result<Self, DirectBootstrapError> {
        self.accept_segment_into_sink(segment)
            .map_err(DirectBootstrapError::from)
    }

    /// Finishes an in-memory verification stream.
    pub fn finish(self) -> Result<ValidatedSnapshotPayload, DirectBootstrapError> {
        let (state_nodes, metadata) = self
            .finish_into_sink()
            .map_err(DirectBootstrapError::from)?;
        Ok(ValidatedSnapshotPayload::from_verified_parts(
            metadata,
            state_nodes,
        ))
    }
}

impl From<DirectBootstrapSinkError<SnapshotStateNodeError>> for DirectBootstrapError {
    fn from(error: DirectBootstrapSinkError<SnapshotStateNodeError>) -> Self {
        match error {
            DirectBootstrapSinkError::Target(error) => Self::Target(error),
            DirectBootstrapSinkError::Snapshot(error) => match error {
                SnapshotPayloadSinkError::Semantic(error) => Self::Snapshot(error),
                SnapshotPayloadSinkError::Insert(error)
                | SnapshotPayloadSinkError::BeginClosure(error)
                | SnapshotPayloadSinkError::Closure(error) => {
                    Self::Snapshot(SnapshotSemanticError::StateNodes(error))
                }
            },
        }
    }
}

/// The manifest must describe the state of exactly the trusted head.
pub fn require_snapshot_target(
    checkpoint: TrustedFinalizedCheckpoint,
    manifest: &StateSnapshotManifest,
) -> Result<(), SnapshotTargetError> {
    if manifest.genesis_id() != checkpoint.genesis_id() {
        return Err(SnapshotTargetError::Genesis);
    }
    SnapshotAnchorHeader::new(manifest, checkpoint.head())?;
    Ok(())
}

/// Verifies a snapshot only at an exact trusted head.
///
/// The committee comes from head-bound snapshot state, never peer input.
pub fn verify_direct_bootstrap(
    checkpoint: TrustedFinalizedCheckpoint,
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    segments: &[SnapshotSegment],
    limits: SnapshotSemanticLimits,
) -> Result<ValidatedSnapshotPayload, DirectBootstrapError> {
    let mut verifier = DirectBootstrapVerifier::new(checkpoint, rules, manifest, limits)?;
    for segment in segments {
        verifier = verifier.accept_segment(segment)?;
    }
    verifier.finish()
}
