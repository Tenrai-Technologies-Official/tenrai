use super::{SnapshotPayloadError, SnapshotPayloadLayout};
use crate::pos::PendingExitQueue;
use crate::{
    CommitteeLimits, GenesisDescriptor, SegmentDescriptor, SnapshotFrame, SnapshotFrameKind,
    SnapshotNamespace, SnapshotSegment, SnapshotSegmentError, StateCommitment,
    StateSnapshotManifest, ValueRoot, encode_snapshot_frames,
};
use tenrai_primitives::Hash384;

struct Fixture {
    genesis: GenesisDescriptor,
    state: StateCommitment,
    manifest: StateSnapshotManifest,
    segments: Vec<SnapshotSegment>,
}

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    })
}

fn state(profile: crate::ConsensusProfile) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        42,
        ValueRoot::new(hash(1), 1),
        hash(2),
        crate::AvailabilityQueue::empty_root(),
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        PendingExitQueue::empty().root(),
        hash(7),
        hash(8),
        hash(9),
        hash(10),
        hash(11),
        hash(12),
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

fn frame(kind: SnapshotFrameKind, key: Hash384) -> SnapshotFrame {
    SnapshotFrame::new(kind, key, vec![1]).unwrap()
}

fn frames(namespace: SnapshotNamespace, state: StateCommitment) -> Vec<SnapshotFrame> {
    match namespace {
        SnapshotNamespace::StateNodes => vec![frame(SnapshotFrameKind::StateNode, hash(80))],
        SnapshotNamespace::RegistrationQueue => {
            vec![frame(SnapshotFrameKind::DirectValue, state.queue_root())]
        }
        SnapshotNamespace::AvailabilityQueue => vec![frame(
            SnapshotFrameKind::DirectValue,
            state.availability_queue_root(),
        )],
        SnapshotNamespace::ProposerPriority => vec![frame(
            SnapshotFrameKind::DirectValue,
            state.proposer_priority_root(),
        )],
        SnapshotNamespace::EpochState => {
            vec![frame(SnapshotFrameKind::CommitteeMembers, hash(81))]
        }
        SnapshotNamespace::Emission => {
            vec![frame(
                SnapshotFrameKind::EmissionRecord,
                state.emission_root(),
            )]
        }
        SnapshotNamespace::Daa => vec![frame(SnapshotFrameKind::DaaRecord, state.daa_root())],
        SnapshotNamespace::Settlement => {
            vec![frame(
                SnapshotFrameKind::DirectValue,
                state.settlement_root(),
            )]
        }
        SnapshotNamespace::EmissionAccounting => vec![frame(
            SnapshotFrameKind::DirectValue,
            state.emission_accounting_root(),
        )],
        SnapshotNamespace::Utxo
        | SnapshotNamespace::BlockStatus
        | SnapshotNamespace::ValidatorRegistry
        | SnapshotNamespace::KeyRegistry
        | SnapshotNamespace::StakeState
        | SnapshotNamespace::Compute
        | SnapshotNamespace::PendingExit
        | SnapshotNamespace::Attendance
        | SnapshotNamespace::PrivateNullifiers
        | SnapshotNamespace::PrivateRecipients
        | SnapshotNamespace::PrivateRecordLog
        | SnapshotNamespace::AnchorChanges
        | SnapshotNamespace::PrivateNoteLog
        | SnapshotNamespace::PrivateSpendLog => Vec::new(),
    }
}

fn segment(
    namespace: SnapshotNamespace,
    index: u32,
    frames: Vec<SnapshotFrame>,
) -> SnapshotSegment {
    SnapshotSegment::new(namespace, index, encode_snapshot_frames(&frames).unwrap()).unwrap()
}

fn manifest_for(
    genesis: GenesisDescriptor,
    state: StateCommitment,
    segments: &[SnapshotSegment],
) -> StateSnapshotManifest {
    let descriptors = segments
        .iter()
        .map(|segment| {
            SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).unwrap(),
            )
            .unwrap()
        })
        .collect();
    StateSnapshotManifest::new(genesis, hash(90), state, descriptors).unwrap()
}

fn fixture() -> Fixture {
    let profile = profile();
    let state = state(profile);
    let genesis = GenesisDescriptor::new(profile, hash(91), hash(92), hash(93)).unwrap();
    let segments = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| segment(namespace, 0, frames(namespace, state)))
        .collect::<Vec<_>>();
    let manifest = manifest_for(genesis, state, &segments);
    Fixture {
        genesis,
        state,
        manifest,
        segments,
    }
}

fn rebuild(fixture: &mut Fixture) {
    fixture.manifest = manifest_for(fixture.genesis, fixture.state, &fixture.segments);
}

fn segment_index(fixture: &Fixture, namespace: SnapshotNamespace, index: u32) -> usize {
    fixture
        .segments
        .iter()
        .position(|segment| segment.namespace() == namespace && segment.index() == index)
        .unwrap()
}

fn validate(fixture: &Fixture) -> Result<(), SnapshotPayloadError> {
    let mut layout = SnapshotPayloadLayout::new(&fixture.manifest);
    for segment in &fixture.segments {
        layout.accept_segment(segment)?;
    }
    layout.finish()
}

#[test]
fn layout_accepts_the_defined_partition() {
    assert_eq!(validate(&fixture()), Ok(()));
}

#[test]
fn every_namespace_rejects_an_unrelated_frame_kind() {
    for namespace in SnapshotNamespace::ALL {
        let mut fixture = fixture();
        let kind = if namespace == SnapshotNamespace::StateNodes || namespace.carries_walked_nodes()
        {
            SnapshotFrameKind::DirectValue
        } else {
            SnapshotFrameKind::StateNode
        };
        let index = segment_index(&fixture, namespace, 0);
        fixture.segments[index] = segment(namespace, 0, vec![frame(kind, hash(99))]);
        rebuild(&mut fixture);

        assert!(
            validate(&fixture).is_err(),
            "{namespace:?} accepted {kind:?}"
        );
    }
}

#[test]
fn direct_values_are_bound_to_the_namespace_root() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::Emission, 0);
    fixture.segments[index] = segment(
        SnapshotNamespace::Emission,
        0,
        vec![frame(SnapshotFrameKind::EmissionRecord, hash(99))],
    );
    rebuild(&mut fixture);

    assert_eq!(
        validate(&fixture),
        Err(SnapshotPayloadError::FrameKey {
            namespace: SnapshotNamespace::Emission,
        })
    );
}

#[test]
fn direct_values_are_unique_across_segments() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::RegistrationQueue, 0);
    let queue_root = fixture.state.queue_root();
    fixture.segments.insert(
        index + 1,
        segment(
            SnapshotNamespace::RegistrationQueue,
            1,
            vec![frame(SnapshotFrameKind::DirectValue, queue_root)],
        ),
    );
    rebuild(&mut fixture);

    assert_eq!(
        validate(&fixture),
        Err(SnapshotPayloadError::DuplicateValue {
            namespace: SnapshotNamespace::RegistrationQueue,
        })
    );
}

#[test]
fn empty_queue_and_node_segments_remain_valid() {
    let mut fixture = fixture();
    let queue = segment_index(&fixture, SnapshotNamespace::RegistrationQueue, 0);
    let nodes = segment_index(&fixture, SnapshotNamespace::StateNodes, 0);
    fixture.segments[queue] =
        SnapshotSegment::new(SnapshotNamespace::RegistrationQueue, 0, Vec::new()).unwrap();
    fixture.segments[nodes] =
        SnapshotSegment::new(SnapshotNamespace::StateNodes, 0, Vec::new()).unwrap();
    rebuild(&mut fixture);

    assert_eq!(validate(&fixture), Ok(()));
}

#[test]
fn segments_must_arrive_in_manifest_order() {
    let fixture = fixture();
    let mut layout = SnapshotPayloadLayout::new(&fixture.manifest);

    assert_eq!(
        layout.accept_segment(&fixture.segments[1]),
        Err(SnapshotPayloadError::Segment(
            SnapshotSegmentError::NamespaceMismatch
        ))
    );
    assert_eq!(
        layout.finish(),
        Err(SnapshotPayloadError::MissingSegment {
            namespace: SnapshotNamespace::Utxo,
            index: 0,
        })
    );
}

#[test]
fn state_nodes_are_unique_across_segments() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::StateNodes, 0);
    fixture.segments.remove(index);
    fixture.segments.insert(
        index,
        segment(
            SnapshotNamespace::StateNodes,
            0,
            vec![frame(SnapshotFrameKind::StateNode, hash(80))],
        ),
    );
    fixture.segments.insert(
        index + 1,
        segment(
            SnapshotNamespace::StateNodes,
            1,
            vec![frame(SnapshotFrameKind::StateNode, hash(80))],
        ),
    );
    rebuild(&mut fixture);

    assert_eq!(
        validate(&fixture),
        Err(SnapshotPayloadError::StateNodeOrder)
    );
}

#[test]
fn committee_members_are_unique_across_segments() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::EpochState, 0);
    fixture.segments.remove(index);
    fixture.segments.insert(
        index,
        segment(
            SnapshotNamespace::EpochState,
            0,
            vec![frame(SnapshotFrameKind::CommitteeMembers, hash(81))],
        ),
    );
    fixture.segments.insert(
        index + 1,
        segment(
            SnapshotNamespace::EpochState,
            1,
            vec![frame(SnapshotFrameKind::CommitteeMembers, hash(81))],
        ),
    );
    rebuild(&mut fixture);

    assert_eq!(
        validate(&fixture),
        Err(SnapshotPayloadError::CommitteeMemberOrder)
    );
}

#[test]
fn private_values_run_in_ascending_key_order_across_segments() {
    let value = |marker| vec![frame(SnapshotFrameKind::DirectValue, hash(marker))];
    for (first, second, expected) in [
        (81, 82, Ok(())),
        (82, 81, Err(SnapshotPayloadError::PrivateValueOrder)),
        (81, 81, Err(SnapshotPayloadError::PrivateValueOrder)),
    ] {
        let mut fixture = fixture();
        let index = segment_index(&fixture, SnapshotNamespace::Compute, 0);
        fixture.segments[index] = segment(SnapshotNamespace::Compute, 0, value(first));
        fixture.segments.insert(
            index + 1,
            segment(SnapshotNamespace::Compute, 1, value(second)),
        );
        rebuild(&mut fixture);
        assert_eq!(validate(&fixture), expected);
    }
}

#[test]
fn a_rejected_later_frame_does_not_advance_the_layout() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::StateNodes, 0);
    let first = frame(SnapshotFrameKind::StateNode, hash(80));
    let second = frame(SnapshotFrameKind::DirectValue, hash(81));
    let mut bytes = first.encode();
    bytes.extend(second.encode());
    fixture.segments[index] =
        SnapshotSegment::new(SnapshotNamespace::StateNodes, 0, bytes).unwrap();
    rebuild(&mut fixture);

    let mut layout = SnapshotPayloadLayout::new(&fixture.manifest);
    for segment in &fixture.segments[..index] {
        layout.accept_segment(segment).unwrap();
    }
    assert_eq!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotPayloadError::UnexpectedFrameKind {
            namespace: SnapshotNamespace::StateNodes,
            kind: SnapshotFrameKind::DirectValue,
        })
    );
    assert_eq!(layout.next_descriptor, index);
    assert_eq!(layout.order.state_node, None);
}

#[test]
fn a_malformed_trailing_frame_does_not_advance_the_layout() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::StateNodes, 0);
    let mut bytes = frame(SnapshotFrameKind::StateNode, hash(80)).encode();
    bytes.push(SnapshotFrameKind::StateNode.as_byte());
    fixture.segments[index] =
        SnapshotSegment::new(SnapshotNamespace::StateNodes, 0, bytes).unwrap();
    rebuild(&mut fixture);

    let mut layout = SnapshotPayloadLayout::new(&fixture.manifest);
    for segment in &fixture.segments[..index] {
        layout.accept_segment(segment).unwrap();
    }
    assert!(matches!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotPayloadError::Frame(_))
    ));
    assert_eq!(layout.next_descriptor, index);
    assert_eq!(layout.order.state_node, None);
}
