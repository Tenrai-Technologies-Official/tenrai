use super::{SnapshotRecordError, SnapshotRecordLayout};
use crate::pos::PendingExitQueue;
use crate::{
    ActiveValidator, CommitteeMembers, DaaControllerState, DaaControllerStateRecord,
    EmissionAccounting, EmissionState, GenesisDescriptor, SegmentDescriptor, SettlementLimits,
    SettlementState, SnapshotFrame, SnapshotFrameKind, SnapshotNamespace, SnapshotPayloadError,
    SnapshotSegment, StateCommitment, StateSnapshotManifest, ValueRoot, encode_snapshot_frames,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};

struct Fixture {
    profile: crate::ConsensusProfile,
    genesis: GenesisDescriptor,
    state: StateCommitment,
    manifest: StateSnapshotManifest,
    segments: Vec<SnapshotSegment>,
}

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(crate::CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    })
}

fn members() -> CommitteeMembers {
    CommitteeMembers::new(vec![ActiveValidator {
        validator_id: hash(20),
        consensus_public_key: [21; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: crate::test_support::validator_endpoint(22),
        weight: 1,
    }])
    .unwrap()
}

fn state(
    profile: crate::ConsensusProfile,
    queue_root: Hash384,
    emission_root: Hash384,
    accounting_root: Hash384,
    daa_root: Hash384,
    settlement_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        ValueRoot::new(hash(1), 1),
        queue_root,
        crate::AvailabilityQueue::empty_root(),
        hash(2),
        hash(3),
        hash(4),
        hash(5),
        PendingExitQueue::empty().root(),
        hash(6),
        hash(7),
        emission_root,
        accounting_root,
        daa_root,
        settlement_root,
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

fn state_with_daa_root(state: StateCommitment, daa_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        daa_root,
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

fn frame(kind: SnapshotFrameKind, key: Hash384, value: Vec<u8>) -> SnapshotFrame {
    SnapshotFrame::new(kind, key, value).unwrap()
}

fn segments(
    state: StateCommitment,
    members: &CommitteeMembers,
    emission: crate::EmissionStateRecord,
    accounting: crate::EmissionAccountingRecord,
    daa: DaaControllerStateRecord,
    settlement: crate::SettlementStateRecord,
) -> Vec<SnapshotSegment> {
    SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            let frames = match namespace {
                SnapshotNamespace::EpochState => vec![frame(
                    SnapshotFrameKind::CommitteeMembers,
                    members.root().unwrap(),
                    members.encode(),
                )],
                SnapshotNamespace::Emission => vec![frame(
                    SnapshotFrameKind::EmissionRecord,
                    state.emission_root(),
                    emission.as_bytes().to_vec(),
                )],
                SnapshotNamespace::Daa => vec![frame(
                    SnapshotFrameKind::DaaRecord,
                    state.daa_root(),
                    daa.as_bytes().to_vec(),
                )],
                SnapshotNamespace::Settlement => vec![frame(
                    SnapshotFrameKind::DirectValue,
                    state.settlement_root(),
                    settlement.to_bytes().to_vec(),
                )],
                SnapshotNamespace::EmissionAccounting => vec![frame(
                    SnapshotFrameKind::DirectValue,
                    state.emission_accounting_root(),
                    accounting.as_bytes().to_vec(),
                )],
                _ => Vec::new(),
            };
            SnapshotSegment::new(namespace, 0, encode_snapshot_frames(&frames).unwrap()).unwrap()
        })
        .collect()
}

fn fixture() -> Fixture {
    let profile = profile();
    let queue_root = crate::RegistrationQueue::default().root();
    let emission = EmissionState::new(profile.emission()).unwrap().record();
    let accounting =
        EmissionAccounting::new(profile.emission(), profile.execution_rules().chain_id())
            .unwrap()
            .record();
    let daa = DaaControllerStateRecord::from_state(
        DaaControllerState::new(
            profile.daa(),
            profile.admission(),
            profile.controller_segment_id(),
            0,
        )
        .unwrap(),
    );
    let settlement = SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0)
        .unwrap()
        .record();
    let state = state(
        profile,
        queue_root,
        emission.commitment(),
        accounting.commitment(),
        daa.commitment(),
        settlement.commitment(),
    );
    let members = members();
    let segments = segments(state, &members, emission, accounting, daa, settlement);
    let genesis = GenesisDescriptor::new(profile, hash(90), state.root(), hash(91)).unwrap();
    let manifest = manifest_for(genesis, state, &segments);
    Fixture {
        profile,
        genesis,
        state,
        manifest,
        segments,
    }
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
    StateSnapshotManifest::new(genesis, hash(92), state, descriptors).unwrap()
}

fn rebuild(fixture: &mut Fixture) {
    fixture.genesis =
        GenesisDescriptor::new(fixture.profile, hash(90), fixture.state.root(), hash(91)).unwrap();
    fixture.manifest = manifest_for(fixture.genesis, fixture.state, &fixture.segments);
}

fn segment_index(fixture: &Fixture, namespace: SnapshotNamespace) -> usize {
    fixture
        .segments
        .iter()
        .position(|segment| segment.namespace() == namespace)
        .unwrap()
}

fn accept_all(fixture: &Fixture) -> Result<(), SnapshotRecordError> {
    let mut layout = SnapshotRecordLayout::new(fixture.profile.into(), &fixture.manifest)?;
    for segment in &fixture.segments {
        layout.accept_segment(segment)?;
    }
    layout.finish()
}

#[test]
fn records_accept_canonical_direct_state() {
    assert_eq!(accept_all(&fixture()), Ok(()));
}

#[test]
fn required_direct_records_cannot_be_omitted() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::Emission);
    fixture.segments[index] =
        SnapshotSegment::new(SnapshotNamespace::Emission, 0, Vec::new()).unwrap();
    rebuild(&mut fixture);

    assert_eq!(
        accept_all(&fixture),
        Err(SnapshotRecordError::MissingRecord {
            namespace: SnapshotNamespace::Emission,
        })
    );
}

#[test]
fn direct_records_must_match_their_committed_roots() {
    let alternatives = [
        (
            SnapshotNamespace::Emission,
            SnapshotFrameKind::EmissionRecord,
            {
                let fixture = fixture();
                let mut state = EmissionState::new(fixture.profile.emission()).unwrap();
                state.next_cut_reward().unwrap();
                state.record().as_bytes().to_vec()
            },
        ),
        (SnapshotNamespace::Daa, SnapshotFrameKind::DaaRecord, {
            let fixture = fixture();
            DaaControllerStateRecord::from_state(
                DaaControllerState::new(
                    fixture.profile.daa(),
                    fixture.profile.admission(),
                    fixture.profile.controller_segment_id(),
                    1,
                )
                .unwrap(),
            )
            .as_bytes()
            .to_vec()
        }),
        (
            SnapshotNamespace::Settlement,
            SnapshotFrameKind::DirectValue,
            {
                let fixture = fixture();
                SettlementState::empty(SettlementLimits::from_profile(fixture.profile).unwrap(), 1)
                    .unwrap()
                    .record()
                    .to_bytes()
                    .to_vec()
            },
        ),
        (
            SnapshotNamespace::EmissionAccounting,
            SnapshotFrameKind::DirectValue,
            {
                let fixture = fixture();
                EmissionAccounting::new(fixture.profile.emission(), hash(99))
                    .unwrap()
                    .record()
                    .as_bytes()
                    .to_vec()
            },
        ),
    ];

    for (namespace, kind, value) in alternatives {
        let mut fixture = fixture();
        let index = segment_index(&fixture, namespace);
        let key = namespace.state_root(fixture.state);
        fixture.segments[index] = SnapshotSegment::new(
            namespace,
            0,
            encode_snapshot_frames(&[frame(kind, key, value)]).unwrap(),
        )
        .unwrap();
        rebuild(&mut fixture);

        assert_eq!(
            accept_all(&fixture),
            Err(SnapshotRecordError::Commitment { namespace })
        );
    }
}

#[test]
fn queue_payload_uses_the_committed_queue_codec() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::RegistrationQueue);
    let key = fixture.state.queue_root();
    fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::RegistrationQueue,
        0,
        encode_snapshot_frames(&[frame(SnapshotFrameKind::DirectValue, key, vec![1])]).unwrap(),
    )
    .unwrap();
    rebuild(&mut fixture);

    assert!(matches!(
        accept_all(&fixture),
        Err(SnapshotRecordError::Queue(_))
    ));
}

#[test]
fn daa_records_are_bound_to_the_active_profile() {
    let mut fixture = fixture();
    let record = DaaControllerStateRecord::from_state(
        DaaControllerState::new(
            fixture.profile.daa(),
            fixture.profile.admission(),
            hash(99),
            0,
        )
        .unwrap(),
    );
    fixture.state = state_with_daa_root(fixture.state, record.commitment());
    let index = segment_index(&fixture, SnapshotNamespace::Daa);
    fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::Daa,
        0,
        encode_snapshot_frames(&[frame(
            SnapshotFrameKind::DaaRecord,
            fixture.state.daa_root(),
            record.as_bytes().to_vec(),
        )])
        .unwrap(),
    )
    .unwrap();
    rebuild(&mut fixture);

    assert_eq!(
        accept_all(&fixture),
        Err(SnapshotRecordError::DaaProfileMismatch)
    );
}

#[test]
fn committee_member_frames_bind_their_root_and_codec() {
    let mut root_fixture = fixture();
    let index = segment_index(&root_fixture, SnapshotNamespace::EpochState);
    let members = members();
    root_fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::EpochState,
        0,
        encode_snapshot_frames(&[frame(
            SnapshotFrameKind::CommitteeMembers,
            hash(99),
            members.encode(),
        )])
        .unwrap(),
    )
    .unwrap();
    rebuild(&mut root_fixture);

    assert_eq!(
        accept_all(&root_fixture),
        Err(SnapshotRecordError::CommitteeMembersRoot)
    );

    let mut malformed_fixture = fixture();
    let index = segment_index(&malformed_fixture, SnapshotNamespace::EpochState);
    let mut invalid = members.encode();
    invalid[..4].copy_from_slice(&0_u32.to_be_bytes());
    malformed_fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::EpochState,
        0,
        encode_snapshot_frames(&[frame(
            SnapshotFrameKind::CommitteeMembers,
            hash(99),
            invalid,
        )])
        .unwrap(),
    )
    .unwrap();
    rebuild(&mut malformed_fixture);

    assert!(matches!(
        accept_all(&malformed_fixture),
        Err(SnapshotRecordError::Committee(_))
    ));
}

#[test]
fn rejected_record_segments_remain_retryable() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::Emission);
    let mut emission = EmissionState::new(fixture.profile.emission()).unwrap();
    emission.next_cut_reward().unwrap();
    fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::Emission,
        0,
        encode_snapshot_frames(&[frame(
            SnapshotFrameKind::EmissionRecord,
            fixture.state.emission_root(),
            emission.record().as_bytes().to_vec(),
        )])
        .unwrap(),
    )
    .unwrap();
    rebuild(&mut fixture);

    let mut layout = SnapshotRecordLayout::new(fixture.profile.into(), &fixture.manifest).unwrap();
    for segment in &fixture.segments[..index] {
        layout.accept_segment(segment).unwrap();
    }
    let expected = Err(SnapshotRecordError::Commitment {
        namespace: SnapshotNamespace::Emission,
    });
    assert_eq!(layout.accept_segment(&fixture.segments[index]), expected);
    assert_eq!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotRecordError::Commitment {
            namespace: SnapshotNamespace::Emission,
        })
    );
}

#[test]
fn structural_rejection_does_not_commit_a_validated_record() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::Emission);
    let emission = EmissionState::new(fixture.profile.emission())
        .unwrap()
        .record();
    fixture.segments[index] = SnapshotSegment::new(
        SnapshotNamespace::Emission,
        0,
        encode_snapshot_frames(&[
            frame(
                SnapshotFrameKind::EmissionRecord,
                fixture.state.emission_root(),
                emission.as_bytes().to_vec(),
            ),
            frame(SnapshotFrameKind::DaaRecord, hash(99), vec![1]),
        ])
        .unwrap(),
    )
    .unwrap();
    rebuild(&mut fixture);

    let mut layout = SnapshotRecordLayout::new(fixture.profile.into(), &fixture.manifest).unwrap();
    for segment in &fixture.segments[..index] {
        layout.accept_segment(segment).unwrap();
    }
    let expected = Err(SnapshotRecordError::Payload(
        SnapshotPayloadError::UnexpectedFrameKind {
            namespace: SnapshotNamespace::Emission,
            kind: SnapshotFrameKind::DaaRecord,
        },
    ));
    assert_eq!(layout.accept_segment(&fixture.segments[index]), expected);
    assert!(!layout.records.emission);
    assert_eq!(
        layout.payload.next_descriptor().unwrap().namespace(),
        SnapshotNamespace::Emission
    );
    assert_eq!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotRecordError::Payload(
            SnapshotPayloadError::UnexpectedFrameKind {
                namespace: SnapshotNamespace::Emission,
                kind: SnapshotFrameKind::DaaRecord,
            },
        ))
    );
}

#[test]
fn malformed_trailing_record_frames_do_not_advance_either_layout() {
    let mut fixture = fixture();
    let index = segment_index(&fixture, SnapshotNamespace::Emission);
    let mut bytes = fixture.segments[index].bytes().to_vec();
    bytes.push(SnapshotFrameKind::EmissionRecord.as_byte());
    fixture.segments[index] = SnapshotSegment::new(SnapshotNamespace::Emission, 0, bytes).unwrap();
    rebuild(&mut fixture);

    let mut layout = SnapshotRecordLayout::new(fixture.profile.into(), &fixture.manifest).unwrap();
    for segment in &fixture.segments[..index] {
        layout.accept_segment(segment).unwrap();
    }
    assert!(matches!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotRecordError::Frame(_))
    ));
    assert!(matches!(
        layout.accept_segment(&fixture.segments[index]),
        Err(SnapshotRecordError::Frame(_))
    ));
}
