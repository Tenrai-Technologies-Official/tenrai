use crate::snapshot::{SnapshotNamespace, StateSnapshotManifest};
use crate::snapshot_frame::{
    SnapshotFrameError, SnapshotFrameKind, SnapshotFrameVisitError, visit_segment_frames,
};
use crate::snapshot_segment::{SnapshotSegment, SnapshotSegmentError};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Structural checks for manifest-bound snapshot payloads.
#[derive(Debug)]
pub struct SnapshotPayloadLayout<'a> {
    manifest: &'a StateSnapshotManifest,
    next_descriptor: usize,
    order: FrameOrder,
    values: DirectValues,
}

/// The last key of each namespace whose frames run in ascending key order.
#[derive(Clone, Copy, Debug, Default)]
struct FrameOrder {
    state_node: Option<Hash384>,
    committee_member: Option<Hash384>,
    private_value: Option<Hash384>,
    private_spend: Option<Hash384>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotPayloadError {
    #[error("snapshot has a segment not described by its manifest")]
    UnexpectedSegment,
    #[error("snapshot is missing manifest segment {namespace:?}/{index}")]
    MissingSegment {
        namespace: SnapshotNamespace,
        index: u32,
    },
    #[error("snapshot namespace {namespace:?} does not carry frames")]
    UnexpectedFrame { namespace: SnapshotNamespace },
    #[error("snapshot namespace {namespace:?} received frame kind {kind:?}")]
    UnexpectedFrameKind {
        namespace: SnapshotNamespace,
        kind: SnapshotFrameKind,
    },
    #[error("snapshot namespace {namespace:?} received a frame with the wrong key")]
    FrameKey { namespace: SnapshotNamespace },
    #[error("snapshot namespace {namespace:?} repeats its direct value")]
    DuplicateValue { namespace: SnapshotNamespace },
    #[error("snapshot state-node frames are not globally ordered")]
    StateNodeOrder,
    #[error("snapshot committee-member frames are not globally ordered")]
    CommitteeMemberOrder,
    #[error("snapshot private value frames are not globally ordered")]
    PrivateValueOrder,
    #[error(transparent)]
    Segment(#[from] SnapshotSegmentError),
    #[error(transparent)]
    Frame(#[from] SnapshotFrameError),
}

#[derive(Clone, Copy, Debug, Default)]
struct DirectValues {
    queue: bool,
    availability_queue: bool,
    proposer_priority: bool,
    emission: bool,
    daa: bool,
    settlement: bool,
    emission_accounting: bool,
}

impl<'a> SnapshotPayloadLayout<'a> {
    pub fn new(manifest: &'a StateSnapshotManifest) -> Self {
        Self {
            manifest,
            next_descriptor: 0,
            order: FrameOrder::default(),
            values: DirectValues::default(),
        }
    }

    pub(crate) fn next_descriptor(&self) -> Option<crate::SegmentDescriptor> {
        self.manifest.segments().get(self.next_descriptor).copied()
    }

    /// Accepts the next manifest-described segment in canonical order.
    pub fn accept_segment(
        &mut self,
        segment: &SnapshotSegment,
    ) -> Result<(), SnapshotPayloadError> {
        let descriptor = self
            .manifest
            .segments()
            .get(self.next_descriptor)
            .copied()
            .ok_or(SnapshotPayloadError::UnexpectedSegment)?;
        segment.require_descriptor(descriptor)?;

        let namespace = descriptor.namespace();
        let mut order = self.order;
        let mut values = self.values;

        visit_segment_frames(namespace, segment.bytes(), |kind, key, _value| {
            validate_frame(
                namespace,
                descriptor.namespace_root(),
                kind,
                key,
                &mut order,
                &mut values,
            )
        })
        .map_err(map_visit_error)?;

        self.order = order;
        self.values = values;
        self.next_descriptor += 1;
        Ok(())
    }

    /// Confirms that every manifest segment was supplied.
    pub fn finish(self) -> Result<(), SnapshotPayloadError> {
        if let Some(descriptor) = self.manifest.segments().get(self.next_descriptor) {
            return Err(SnapshotPayloadError::MissingSegment {
                namespace: descriptor.namespace(),
                index: descriptor.index(),
            });
        }
        Ok(())
    }
}

fn validate_frame(
    namespace: SnapshotNamespace,
    namespace_root: Hash384,
    kind: SnapshotFrameKind,
    key: Hash384,
    order: &mut FrameOrder,
    values: &mut DirectValues,
) -> Result<(), SnapshotPayloadError> {
    match namespace {
        SnapshotNamespace::StateNodes => {
            require_kind(namespace, kind, SnapshotFrameKind::StateNode)?;
            advance_key(
                &mut order.state_node,
                key,
                SnapshotPayloadError::StateNodeOrder,
            )
        }
        // The installer checks the trie walk order node by node.
        SnapshotNamespace::Utxo
        | SnapshotNamespace::BlockStatus
        | SnapshotNamespace::KeyRegistry
        | SnapshotNamespace::PrivateNullifiers
        | SnapshotNamespace::PrivateRecipients => {
            require_kind(namespace, kind, SnapshotFrameKind::StateNode)
        }
        SnapshotNamespace::EpochState => {
            require_kind(namespace, kind, SnapshotFrameKind::CommitteeMembers)?;
            advance_key(
                &mut order.committee_member,
                key,
                SnapshotPayloadError::CommitteeMemberOrder,
            )
        }
        // Validate rows in index order against the committed log.
        SnapshotNamespace::PrivateRecordLog | SnapshotNamespace::PrivateNoteLog => {
            require_kind(namespace, kind, SnapshotFrameKind::DirectValue)
        }
        SnapshotNamespace::PrivateSpendLog => {
            require_kind(namespace, kind, SnapshotFrameKind::DirectValue)?;
            advance_key(
                &mut order.private_spend,
                key,
                SnapshotPayloadError::PrivateValueOrder,
            )
        }
        // Read rows in descending height order and bind them to the recovery anchors.
        SnapshotNamespace::AnchorChanges => {
            require_kind(namespace, kind, SnapshotFrameKind::AnchorChange)
        }
        // The compute root commits the values this section must contain.
        SnapshotNamespace::Compute => {
            require_kind(namespace, kind, SnapshotFrameKind::DirectValue)?;
            advance_key(
                &mut order.private_value,
                key,
                SnapshotPayloadError::PrivateValueOrder,
            )
        }
        SnapshotNamespace::RegistrationQueue => accept_direct(
            &mut values.queue,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DirectValue,
        ),
        SnapshotNamespace::AvailabilityQueue => accept_direct(
            &mut values.availability_queue,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DirectValue,
        ),
        SnapshotNamespace::ProposerPriority => accept_direct(
            &mut values.proposer_priority,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DirectValue,
        ),
        SnapshotNamespace::Emission => accept_direct(
            &mut values.emission,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::EmissionRecord,
        ),
        SnapshotNamespace::Daa => accept_direct(
            &mut values.daa,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DaaRecord,
        ),
        SnapshotNamespace::Settlement => accept_direct(
            &mut values.settlement,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DirectValue,
        ),
        SnapshotNamespace::EmissionAccounting => accept_direct(
            &mut values.emission_accounting,
            namespace,
            namespace_root,
            kind,
            key,
            SnapshotFrameKind::DirectValue,
        ),
        SnapshotNamespace::ValidatorRegistry
        | SnapshotNamespace::StakeState
        | SnapshotNamespace::PendingExit
        | SnapshotNamespace::Attendance => Err(SnapshotPayloadError::UnexpectedFrame { namespace }),
    }
}

fn require_kind(
    namespace: SnapshotNamespace,
    actual: SnapshotFrameKind,
    expected: SnapshotFrameKind,
) -> Result<(), SnapshotPayloadError> {
    if actual != expected {
        return Err(SnapshotPayloadError::UnexpectedFrameKind {
            namespace,
            kind: actual,
        });
    }
    Ok(())
}

fn advance_key(
    last: &mut Option<Hash384>,
    key: Hash384,
    error: SnapshotPayloadError,
) -> Result<(), SnapshotPayloadError> {
    if last.is_some_and(|previous| previous >= key) {
        return Err(error);
    }
    *last = Some(key);
    Ok(())
}

fn accept_direct(
    seen: &mut bool,
    namespace: SnapshotNamespace,
    namespace_root: Hash384,
    kind: SnapshotFrameKind,
    key: Hash384,
    expected_kind: SnapshotFrameKind,
) -> Result<(), SnapshotPayloadError> {
    require_kind(namespace, kind, expected_kind)?;
    if key != namespace_root {
        return Err(SnapshotPayloadError::FrameKey { namespace });
    }
    if *seen {
        return Err(SnapshotPayloadError::DuplicateValue { namespace });
    }
    *seen = true;
    Ok(())
}

fn map_visit_error(error: SnapshotFrameVisitError<SnapshotPayloadError>) -> SnapshotPayloadError {
    match error {
        SnapshotFrameVisitError::Frame(error) => SnapshotPayloadError::Frame(error),
        SnapshotFrameVisitError::Visitor(error) => error,
    }
}

#[cfg(test)]
#[path = "tests/snapshot_payload.rs"]
mod tests;
