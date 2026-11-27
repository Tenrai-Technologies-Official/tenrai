use super::*;

#[test]
fn semantic_validation_limits_reject_empty_walk_budgets() {
    let nodes = SnapshotStateNodeLimits::new(1, 1).unwrap();
    assert_eq!(
        SnapshotSemanticLimits::new(nodes, 0, 1, 1),
        Err(SnapshotSemanticLimitsError::ZeroEncodedBytes)
    );
    assert_eq!(
        SnapshotSemanticLimits::new(nodes, 1, 0, 1),
        Err(SnapshotSemanticLimitsError::ZeroMapNodes)
    );
    assert_eq!(
        SnapshotSemanticLimits::new(nodes, 1, 1, 0),
        Err(SnapshotSemanticLimitsError::ZeroOrderedIndexNodes)
    );
}

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn target(marker: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = marker;
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn profile() -> ConsensusProfile {
    ConsensusProfile::with_committee(
        Network::Development,
        NetworkIdentity {
            chain_id: hash(1),
            work_profile_id: hash(2),
            registration_profile_id: hash(3),
            controller_segment_id: hash(4),
            initial_target: target(1),
            pow_limit: target(2),
        },
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .unwrap()
}

pub(super) fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

pub(super) fn validator(
    profile: ConsensusProfile,
    allocations: &GenesisAllocationManifest,
) -> GenesisValidator {
    let bond = profile.stake_admission_policy().minimum_self_bond_atoms();
    let index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.amount == bond)
        .unwrap();
    GenesisValidator {
        validator_id: hash(8),
        owner_lock: lock(5),
        reward_lock: lock(7),
        consensus_public_key: MlDsa65KeygenSeed::from_bytes([9; 32])
            .public_key()
            .to_bytes(),
        endpoint: crate::test_support::validator_endpoint(8),
        self_bond_allocation: index,
        commission_bps: 100,
    }
}

pub(super) fn genesis() -> (ConsensusProfile, GenesisState) {
    let profile = profile();
    let bond = profile.stake_admission_policy().minimum_self_bond_atoms();
    let total = profile.emission().developer_allocation_atoms();
    let allocations = GenesisAllocationManifest::new(
        profile.emission(),
        vec![
            GenesisAllocation::new(lock(5), bond).unwrap(),
            GenesisAllocation::new(lock(6), total - 3 * bond).unwrap(),
            GenesisAllocation::new(lock(7), bond).unwrap(),
            GenesisAllocation::new(lock(8), bond).unwrap(),
        ],
    )
    .unwrap();
    let validator = validator(profile, &allocations);
    (
        profile,
        build_genesis_state(profile, &allocations, &[validator]).unwrap(),
    )
}

pub(super) fn frame(kind: SnapshotFrameKind, key: Hash384, value: Vec<u8>) -> SnapshotFrame {
    SnapshotFrame::new(kind, key, value).unwrap()
}

pub(super) fn segments(profile: ConsensusProfile, genesis: &GenesisState) -> Vec<SnapshotSegment> {
    let bundle = genesis.bundle();
    let state = bundle.state();
    let mut nodes: BTreeMap<_, _> = genesis.nodes().iter().cloned().collect();
    for (id, bytes) in bundle.epoch_state_nodes() {
        assert!(nodes.insert(id, bytes.to_vec()).is_none());
    }
    let node_limits = SnapshotStateNodeLimits::new(100_000, 64 * 1024 * 1024).unwrap();
    let source = crate::SnapshotStateNodes::new(nodes, node_limits).unwrap();
    let settlement =
        SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0).unwrap();
    let nodes = collect_finalized_snapshot_nodes(
        profile.into(),
        state,
        settlement.record(),
        &source,
        node_limits,
    )
    .unwrap();

    SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            if let Some(map) = snapshot_walked_map(namespace, state, None) {
                let mut frames = Vec::new();
                map.visit_reachable_nodes(
                    &source,
                    WalkLimits::new(100_000, 100_000),
                    |id, bytes| {
                        frames.push(frame(SnapshotFrameKind::StateNode, id, bytes));
                        Ok::<(), std::convert::Infallible>(())
                    },
                )
                .unwrap();
                let encoded = encode_segment_frames(namespace, &frames).unwrap();
                return SnapshotSegment::new(namespace, 0, encoded).unwrap();
            }
            let frames = match namespace {
                SnapshotNamespace::ProposerPriority => vec![frame(
                    SnapshotFrameKind::DirectValue,
                    state.proposer_priority_root(),
                    bundle.proposer_priority_state().to_bytes(),
                )],
                SnapshotNamespace::EpochState => vec![frame(
                    SnapshotFrameKind::CommitteeMembers,
                    bundle.epoch_snapshot().committee_members_root(),
                    bundle.committee_members().encode(),
                )],
                SnapshotNamespace::Emission => vec![frame(
                    SnapshotFrameKind::EmissionRecord,
                    state.emission_root(),
                    bundle.emission_state().as_bytes().to_vec(),
                )],
                SnapshotNamespace::Daa => vec![frame(
                    SnapshotFrameKind::DaaRecord,
                    state.daa_root(),
                    bundle.daa_state().as_bytes().to_vec(),
                )],
                SnapshotNamespace::Settlement => vec![frame(
                    SnapshotFrameKind::DirectValue,
                    state.settlement_root(),
                    settlement.record().to_bytes().to_vec(),
                )],
                SnapshotNamespace::EmissionAccounting => vec![frame(
                    SnapshotFrameKind::DirectValue,
                    state.emission_accounting_root(),
                    bundle.emission_accounting().as_bytes().to_vec(),
                )],
                SnapshotNamespace::StateNodes => nodes
                    .iter()
                    .map(|(id, bytes)| frame(SnapshotFrameKind::StateNode, *id, bytes.clone()))
                    .collect(),
                _ => Vec::new(),
            };
            SnapshotSegment::new(namespace, 0, encode_snapshot_frames(&frames).unwrap()).unwrap()
        })
        .collect()
}

pub(super) fn manifest(
    genesis: &GenesisState,
    segments: &[SnapshotSegment],
) -> StateSnapshotManifest {
    let state = genesis.bundle().state();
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
    StateSnapshotManifest::new(
        genesis.descriptor(),
        genesis.descriptor().finalized_head().cut_id(),
        state,
        descriptors,
    )
    .unwrap()
}

#[test]
fn canonical_genesis_snapshot_has_a_complete_typed_state_node_closure() {
    let (profile, genesis) = genesis();
    let segments = segments(profile, &genesis);
    let manifest = manifest(&genesis, &segments);

    assert!(validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()).is_ok());
}

#[test]
fn validated_snapshot_payload_keeps_only_installable_records() {
    let (profile, genesis) = genesis();
    let segments = segments(profile, &genesis);
    let manifest = manifest(&genesis, &segments);
    let payload =
        materialize_snapshot_payload(profile.into(), &manifest, &segments, limits()).unwrap();
    let bundle = genesis.bundle();

    assert!(!payload.state_nodes().is_empty());
    assert_eq!(payload.manifest_commitment(), manifest.commitment());
    assert_eq!(payload.state(), manifest.state());
    assert!(payload.matches_manifest(&manifest));
    let mismatched = StateSnapshotManifest::new(
        genesis.descriptor(),
        hash(240),
        manifest.state(),
        manifest.segments().to_vec(),
    )
    .unwrap();
    assert!(!payload.matches_manifest(&mismatched));
    assert!(payload.registration_queue().is_none());
    assert!(payload.availability_queue().is_none());
    assert_eq!(
        payload.proposer_priority(),
        bundle.proposer_priority_state().to_bytes()
    );
    assert_eq!(payload.emission(), bundle.emission_state().as_bytes());
    assert_eq!(payload.daa(), bundle.daa_state().as_bytes());
    assert_eq!(
        payload.settlement(),
        SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0,)
            .unwrap()
            .record()
            .to_bytes()
    );
    assert_eq!(
        payload.emission_accounting(),
        bundle.emission_accounting().as_bytes()
    );
    assert_eq!(
        payload
            .committee_members()
            .get(&bundle.epoch_snapshot().committee_members_root()),
        Some(&bundle.committee_members().encode())
    );
    assert_eq!(
        payload.active_committee().validator_set_id(),
        genesis.descriptor().finalized_head().validator_set_id()
    );
}

#[test]
fn incremental_snapshot_payload_matches_slice_materialization() {
    let (profile, genesis) = genesis();
    let segments = segments(profile, &genesis);
    let manifest = manifest(&genesis, &segments);
    let expected =
        materialize_snapshot_payload(profile.into(), &manifest, &segments, limits()).unwrap();

    let mut verifier = SnapshotPayloadVerifier::new(profile.into(), &manifest, limits()).unwrap();
    for segment in &segments {
        verifier = verifier.accept_segment(segment).unwrap();
    }

    assert_eq!(verifier.finish().unwrap(), expected);
}

#[test]
fn generic_state_node_sink_validates_a_complete_snapshot() {
    let (profile, genesis) = genesis();
    let segments = segments(profile, &genesis);
    let manifest = manifest(&genesis, &segments);
    let sink = StagedNodeStore::new(limits().state_nodes());
    let mut verifier =
        SnapshotPayloadSinkVerifier::new(profile.into(), &manifest, limits(), sink).unwrap();
    for segment in &segments {
        verifier = verifier.accept_segment(segment).unwrap();
    }

    let (sink, metadata) = verifier.finish().unwrap();
    assert_eq!(metadata.state(), manifest.state());
    assert_eq!(
        metadata.active_committee().validator_set_id(),
        genesis.descriptor().finalized_head().validator_set_id()
    );
    assert_eq!(sink.nodes.require_complete_closure(), Ok(()));
}

#[test]
fn generic_state_node_sink_rejects_an_incomplete_closure() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
        .unwrap();
    let mut frames = decode_snapshot_frames(segments[index].bytes()).unwrap();
    frames.push(frame(SnapshotFrameKind::StateNode, hash(255), vec![1]));
    frames.sort_unstable_by_key(|frame| (frame.kind(), frame.key()));
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::StateNodes,
        0,
        encode_snapshot_frames(&frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);
    let sink = StagedNodeStore::new(limits().state_nodes());
    let mut verifier =
        SnapshotPayloadSinkVerifier::new(profile.into(), &manifest, limits(), sink).unwrap();
    for segment in &segments {
        verifier = verifier.accept_segment(segment).unwrap();
    }

    assert!(matches!(
        verifier.finish(),
        Err(SnapshotPayloadSinkError::Closure(
            SnapshotStateNodeError::ClosureMismatch
        ))
    ));
}

#[test]
fn direct_bootstrap_requires_the_exact_local_checkpoint() {
    let (profile, genesis) = genesis();
    let segments = segments(profile, &genesis);
    let manifest = manifest(&genesis, &segments);
    let payload =
        materialize_snapshot_payload(profile.into(), &manifest, &segments, limits()).unwrap();
    let head = genesis.descriptor().finalized_head();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(manifest.genesis_id(), head);

    let mut disk_ready = DirectBootstrapVerifier::new_with_sink(
        checkpoint,
        profile.into(),
        &manifest,
        limits(),
        SnapshotStateNodes::empty(limits().state_nodes()),
    )
    .unwrap();
    for segment in &segments {
        disk_ready = disk_ready.accept_segment_into_sink(segment).unwrap();
    }
    let (state_nodes, metadata) = disk_ready.finish_into_sink().unwrap();
    assert_eq!(metadata.state(), payload.state());
    assert_eq!(metadata.active_committee(), payload.active_committee());
    assert_eq!(
        metadata.committee(head.validator_set_id()),
        Some(payload.active_committee()),
        "the committee that finalized the head is among the recorded ones"
    );
    assert_eq!(state_nodes.len(), payload.state_nodes().len());

    let mut verifier =
        DirectBootstrapVerifier::new(checkpoint, profile.into(), &manifest, limits()).unwrap();
    for segment in &segments {
        verifier = verifier.accept_segment(segment).unwrap();
    }
    let streamed = verifier.finish().unwrap();
    assert_eq!(streamed.state(), payload.state());
    assert_eq!(streamed.active_committee(), payload.active_committee());

    let restored =
        verify_direct_bootstrap(checkpoint, profile.into(), &manifest, &segments, limits())
            .unwrap();
    assert_eq!(restored.state(), payload.state());
    assert_eq!(restored.active_committee(), payload.active_committee());

    let foreign_checkpoint = TrustedFinalizedCheckpoint::for_test(hash(250), head);
    assert!(matches!(
        verify_direct_bootstrap(
            foreign_checkpoint,
            profile.into(),
            &manifest,
            &segments,
            limits()
        ),
        Err(DirectBootstrapError::Target(SnapshotTargetError::Genesis))
    ));
    let mut other = head.encode();
    other[66..114].copy_from_slice(hash(251).as_bytes());
    let other_head = crate::FinalizedHead::decode_record(&other)
        .unwrap()
        .into_head();
    let other_checkpoint = TrustedFinalizedCheckpoint::for_test(manifest.genesis_id(), other_head);
    assert!(matches!(
        verify_direct_bootstrap(
            other_checkpoint,
            profile.into(),
            &manifest,
            &segments,
            limits()
        ),
        Err(DirectBootstrapError::Target(SnapshotTargetError::Anchor(
            crate::SnapshotAnchorHeaderError::CutId
        )))
    ));
}

#[test]
fn node_collection_rejects_a_settlement_record_from_another_state() {
    let (profile, genesis) = genesis();
    let source = crate::SnapshotStateNodes::new(
        std::iter::empty::<(Hash384, Vec<u8>)>(),
        SnapshotStateNodeLimits::new(1, 1).unwrap(),
    )
    .unwrap();
    let wrong = SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 1)
        .unwrap()
        .record();

    assert!(matches!(
        collect_finalized_snapshot_nodes(
            profile.into(),
            genesis.bundle().state(),
            wrong,
            &source,
            SnapshotStateNodeLimits::new(1, 1).unwrap(),
        ),
        Err(crate::SnapshotStateNodeCollectionError::SettlementRoot)
    ));
}

#[test]
fn unreachable_state_nodes_cannot_be_sealed_as_a_snapshot() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
        .unwrap();
    let mut frames = decode_snapshot_frames(segments[index].bytes()).unwrap();
    frames.push(frame(SnapshotFrameKind::StateNode, hash(255), vec![1]));
    frames.sort_unstable_by_key(|frame| (frame.kind(), frame.key()));
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::StateNodes,
        0,
        encode_snapshot_frames(&frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(matches!(
        validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()),
        Err(SnapshotSemanticError::StateNodes(
            SnapshotStateNodeError::ClosureMismatch
        ))
    ));
}

#[test]
fn missing_state_nodes_fail_without_a_durable_store_fallback() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
        .unwrap();
    let mut frames = decode_snapshot_frames(segments[index].bytes()).unwrap();
    frames.remove(0);
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::StateNodes,
        0,
        encode_snapshot_frames(&frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()).is_err());
}

#[test]
fn state_node_bytes_are_bound_to_their_content_address() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
        .unwrap();
    let mut frames = decode_snapshot_frames(segments[index].bytes()).unwrap();
    let node = frames
        .iter()
        .position(|frame| frame.kind() == SnapshotFrameKind::StateNode)
        .unwrap();
    let mut bytes = frames[node].value().to_vec();
    bytes[0] ^= 1;
    frames[node] = frame(SnapshotFrameKind::StateNode, frames[node].key(), bytes);
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::StateNodes,
        0,
        encode_snapshot_frames(&frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()).is_err());
}
