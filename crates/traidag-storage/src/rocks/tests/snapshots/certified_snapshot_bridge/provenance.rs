use super::*;

pub(super) fn epoch_state(
    profile: ConsensusProfile,
    snapshot: EpochSnapshot,
) -> (EpochState, EpochNodes) {
    let nodes = EpochNodes::default();
    let state = EpochState::empty();
    let mut overlay = state.overlay(profile.into(), &nodes);
    overlay.insert(snapshot).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply(&update).unwrap();
    let nodes = EpochNodes(
        update
            .nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect(),
    );
    (state, nodes)
}

pub(super) fn state(
    profile: ConsensusProfile,
    height: u64,
    epoch_state_root: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(6); 48]),
        epoch_state_root,
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        disabled_compute_root(),
        profile.params_hash(),
    )
}

pub(super) fn head(
    profile: ConsensusProfile,
    state: StateCommitment,
    cut_marker: u8,
    validator_set_id: Hash384,
) -> FinalizedHead {
    let mut encoded = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(profile.execution_rules().chain_id().as_bytes());
    encoded[48..50].copy_from_slice(&profile.execution_rules().protocol_version().to_be_bytes());
    encoded[50..58].copy_from_slice(&state.height().to_be_bytes());
    encoded[58..66].copy_from_slice(&state.height().to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([cut_marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(state.root().as_bytes());
    encoded[162..210].copy_from_slice(validator_set_id.as_bytes());
    encoded[210..258].copy_from_slice(profile.params_hash().as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

pub(super) fn candidate(
    profile: ConsensusProfile,
    committee: &ActiveCommittee,
    height: u64,
    marker: u8,
) -> CutCandidate {
    candidate_with_epoch_state(
        profile,
        committee,
        height,
        marker,
        Hash384([marker.wrapping_add(20); 48]),
    )
}

pub(super) fn candidate_with_epoch_state(
    profile: ConsensusProfile,
    committee: &ActiveCommittee,
    height: u64,
    marker: u8,
    epoch_state_root: Hash384,
) -> CutCandidate {
    let state = state(profile, height, epoch_state_root, marker);
    CutCandidate::new(
        CutCommitment::new(
            profile.execution_rules().chain_id(),
            profile.execution_rules().protocol_version(),
            height,
            height,
            Hash384([marker.wrapping_add(1); 48]),
            Hash384([marker.wrapping_add(2); 48]),
            Hash384([marker.wrapping_add(3); 48]),
            state.root(),
            committee.validator_set_id(),
            profile.params_hash(),
            no_transition_id(),
            Hash384([marker.wrapping_add(4); 48]),
            Hash384([marker.wrapping_add(5); 48]),
            ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

pub(super) fn target_certificate(candidate: CutCandidate, key: &MlDsa65KeygenSeed) -> Certificate {
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            7,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        key,
        [31; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

#[test]
fn verified_bridge_is_sync_persisted_and_rechecked_after_restart() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let key = stored.key();
    assert_eq!(stored.bridge(), &bridge);
    assert_eq!(
        store.latest_certified_snapshot_bridge_keys(1).unwrap(),
        vec![key]
    );
    assert!(matches!(
        store.latest_certified_snapshot_bridge_keys(0),
        Err(CertifiedSnapshotBridgeStoreError::ListLimit { .. })
    ));
    {
        let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
        assert!(store.db.get_cf(&column, key.encode()).unwrap().is_some());
        assert_eq!(
            store
                .db
                .get_cf(&column, successor_index_key(checkpoint.head()))
                .unwrap(),
            Some(key.encode())
        );
    }
    drop(store);

    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let loaded = reopened
        .load_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            key,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(loaded, stored);
    assert_eq!(
        reopened
            .load_rooted_certified_snapshot_bridge_path(
                genesis,
                profile.into(),
                checkpoint,
                CertifiedSnapshotBridgeLimits::standard(),
            )
            .unwrap(),
        vec![stored]
    );
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn rooted_provenance_replays_only_the_verified_successor_chain() {
    let (profile, genesis, checkpoint, first_bridge, second_bridge) = sequential_bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-rooted-path");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let first = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &first_bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let second = store
        .store_certified_snapshot_bridge_from_anchor(
            genesis,
            profile.into(),
            first.target(),
            &second_bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();

    assert_eq!(
        store
            .load_rooted_certified_snapshot_bridge_path(
                genesis,
                profile.into(),
                checkpoint,
                CertifiedSnapshotBridgeLimits::standard(),
            )
            .unwrap(),
        vec![first.clone(), second.clone()]
    );
    assert_eq!(
        store
            .load_rooted_certified_snapshot_bridge_path_from_anchor(
                genesis,
                profile.into(),
                first.target(),
                CertifiedSnapshotBridgeLimits::standard(),
            )
            .unwrap(),
        vec![second]
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn alternate_quorums_for_one_bridge_body_share_a_successor() {
    let (profile, genesis, checkpoint, first, alternate, _) = quorum_bridge_variants_fixture();
    let limits = CertifiedSnapshotBridgeLimits::standard();
    assert_eq!(
        first.links()[0].bridge_certificate().body(),
        alternate.links()[0].bridge_certificate().body()
    );
    let first_encoded = first.encode(profile.into(), limits).unwrap();
    let alternate_encoded = alternate.encode(profile.into(), limits).unwrap();
    assert_ne!(first_encoded, alternate_encoded);

    let path = test_directory("certified-snapshot-bridge-alternate-quorums");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &first,
            limits,
        )
        .unwrap();
    let alternate_stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &alternate,
            limits,
        )
        .unwrap();
    let expected = if first_encoded < alternate_encoded {
        &first
    } else {
        &alternate
    };
    let keys = store.latest_certified_snapshot_bridge_keys(2).unwrap();
    assert_eq!(keys, vec![alternate_stored.key()]);
    let loaded = store
        .load_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            keys[0],
            limits,
        )
        .unwrap()
        .unwrap();
    assert_eq!(loaded.bridge(), expected);
    assert_eq!(
        store
            .load_rooted_certified_snapshot_bridge_path(genesis, profile.into(), checkpoint, limits)
            .unwrap(),
        vec![loaded]
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn different_bridge_bodies_from_one_source_conflict() {
    let (profile, genesis, checkpoint, first, _, conflicting) = quorum_bridge_variants_fixture();
    let path = test_directory("certified-snapshot-bridge-body-conflict");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &first,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    assert!(matches!(
        store.store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &conflicting,
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeStoreError::SuccessorConflict { height })
            if height == checkpoint.head().height()
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn corrupted_bridge_bytes_are_not_treated_as_authority() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-corrupt");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    store
        .db
        .put_cf(&column, stored.key().encode(), b"not-a-bridge")
        .unwrap();

    assert!(matches!(
        store.load_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            stored.key(),
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeStoreError::Bridge(_))
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn key_cannot_rebind_a_bridge_to_another_source() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-source");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let wrong = CertifiedSnapshotBridgeKey::new(
        genesis.finalized_head(),
        stored.key().target_head(),
        stored.key().commitment(),
    );
    assert!(matches!(
        store.load_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            wrong,
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeStoreError::KeyMismatch)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_successor_index_is_never_used_as_provenance() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-malformed-successor");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();

    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    store
        .db
        .put_cf(
            &column,
            successor_index_key(checkpoint.head()),
            b"not-a-certified-snapshot-bridge-key",
        )
        .unwrap();

    assert!(matches!(
        store.load_rooted_certified_snapshot_bridge_path(
            genesis,
            profile.into(),
            checkpoint,
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeStoreError::MalformedSuccessor)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn unindexed_raw_bridge_is_not_selected_as_provenance() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-unindexed");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();

    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    store
        .db
        .delete_cf(&column, successor_index_key(checkpoint.head()))
        .unwrap();
    assert!(
        store
            .load_rooted_certified_snapshot_bridge_path(
                genesis,
                profile.into(),
                checkpoint,
                CertifiedSnapshotBridgeLimits::standard(),
            )
            .unwrap()
            .is_empty()
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn conflicting_successor_index_is_not_rebound() {
    let (profile, genesis, checkpoint, bridge) = bridge_fixture();
    let path = test_directory("certified-snapshot-bridge-successor-conflict");
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let stored = store
        .store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let conflicting = CertifiedSnapshotBridgeKey::new(
        checkpoint.head(),
        stored.key().target_head(),
        Hash384([91; 48]),
    );
    let column = store.cf(schema::CF_SNAPSHOT_BRIDGE).unwrap();
    store
        .db
        .put_cf(
            &column,
            successor_index_key(checkpoint.head()),
            conflicting.encode(),
        )
        .unwrap();

    // The index names a bridge this store cannot check, so nothing replaces it.
    assert!(matches!(
        store.store_certified_snapshot_bridge_from_checkpoint(
            genesis,
            profile.into(),
            checkpoint,
            &bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)
    ));
    assert_eq!(
        store
            .db
            .get_cf(&column, successor_index_key(checkpoint.head()))
            .unwrap(),
        Some(conflicting.encode())
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn provenance_validation_rejects_cycles_and_regressions() {
    let (profile, _genesis, checkpoint, _) = bridge_fixture();
    let source = checkpoint.head();
    assert!(matches!(
        validate_provenance_successor(source, source, &[source]),
        Err(CertifiedSnapshotBridgeStoreError::ProvenanceCycle { height })
            if height == source.height()
    ));

    let prior = head(
        profile,
        state(profile, 0, Hash384([92; 48]), 93),
        94,
        source.validator_set_id(),
    );
    assert!(matches!(
        validate_provenance_successor(source, prior, &[source]),
        Err(CertifiedSnapshotBridgeStoreError::ProvenanceRegression {
            source_height,
            target_height,
        }) if source_height == source.height() && target_height == prior.height()
    ));
}
