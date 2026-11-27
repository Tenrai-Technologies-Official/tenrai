use super::*;

#[test]
fn epoch_snapshot_records_round_trip_and_bind_their_source() {
    let profile = profile();
    let (stake, store) = stake_state_with_last_heartbeat(1);
    let source_height = profile.epoch_rules().snapshot_source_height(3).unwrap();
    let committee = committee_for_stake(profile, &stake, &store);
    let (attendance, attendance_reader) =
        attendance_for_snapshot_epoch_with_committees(3, &committee, &committee);
    let source = resolved(
        profile,
        commitment_with_attendance(
            profile,
            source_height,
            &stake,
            Hash384([20; 48]),
            21,
            attendance.root(),
        ),
        22,
    );
    let (snapshot, _snapshot_members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        source,
        &stake,
        store.validator_reader(),
        store.position_reader(),
        &attendance_reader,
        3,
    )
    .unwrap();

    let decoded = EpochSnapshot::decode_record(profile.into(), &snapshot.encode_record()).unwrap();
    assert_eq!(decoded, snapshot);
    assert_eq!(decoded.verify_source(profile.into(), source), Ok(()));

    let wrong_source = resolved(
        profile,
        commitment_with_attendance(
            profile,
            source_height,
            &stake,
            Hash384([20; 48]),
            23,
            attendance.root(),
        ),
        22,
    );
    assert_eq!(
        decoded.verify_source(profile.into(), wrong_source),
        Err(EpochSnapshotError::SourceMismatch)
    );
}

#[test]
fn epoch_state_lookup_accepts_a_single_snapshot() {
    let profile = profile();
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([31; 48]),
            consensus_public_key: [32; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: crate::test_support::validator_endpoint(32),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        7,
        0,
        EpochSnapshotOrigin::Finalized {
            height: profile.epoch_rules().snapshot_source_height(7).unwrap(),
            cut_id: Hash384([33; 48]),
            state_root: Hash384([34; 48]),
        },
        Hash384([35; 48]),
        Hash384([36; 48]),
        &committee,
    )
    .unwrap();
    let state = EpochState::empty();
    let mut store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &store);
    overlay.insert(snapshot.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state.snapshot(profile.into(), &store, 7),
        Ok(Some(snapshot))
    );
    assert_eq!(state.snapshot(profile.into(), &store, 8), Ok(None));
    assert_ne!(state.root(), EpochState::empty().root());
}

#[test]
fn epoch_snapshot_membership_proofs_bind_the_record_to_the_epoch_state_root() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (snapshot, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &epoch_store);
    overlay.insert(snapshot.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    let proof = state
        .prove_snapshot(&epoch_store, snapshot.epoch())
        .unwrap();
    let proof_bytes = EpochState::encode_membership_proof(&proof);
    let record = snapshot.encode_record();

    assert!(proof_bytes.len() <= MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES);
    assert_eq!(
        EpochState::verify_snapshot_membership_bytes_at_root(
            profile.into(),
            state.root(),
            snapshot.epoch(),
            &record,
            &proof_bytes,
        ),
        Ok(snapshot)
    );
    assert_eq!(
        EpochState::verify_snapshot_membership_at_root(
            profile.into(),
            Hash384([99; 48]),
            0,
            &record,
            &proof,
        ),
        Err(EpochStateError::StateMap(MapError::ProofMismatch))
    );
    let mut substituted_record = record.clone();
    let last = substituted_record.len() - 1;
    substituted_record[last] ^= 1;
    assert_eq!(
        EpochState::verify_snapshot_membership_at_root(
            profile.into(),
            state.root(),
            0,
            &substituted_record,
            &proof,
        ),
        Err(EpochStateError::StateMap(MapError::ProofMismatch))
    );
    assert_eq!(
        EpochState::decode_membership_proof(&vec![
            0;
            MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES + 1
        ]),
        Err(EpochStateError::StateMap(MapError::ProofTooLarge))
    );
}

#[test]
fn epoch_snapshot_membership_rejects_a_record_under_another_epoch_key() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (snapshot, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let snapshot_epoch = 1;
    let initial = StateMap::new(crate::patricia::maps::EPOCH_STATE_MAP);
    let mut store = MemoryNodeStore::default();
    let key = *epoch_snapshot_map_key(snapshot_epoch).as_bytes();
    let record = snapshot.encode_record();
    let update = initial
        .insert(&store, key, MapValue::new(record.clone(), 0))
        .unwrap();
    let root = update.root();
    let map = initial.apply(&update).unwrap();
    store.apply(&initial, update).unwrap();
    let proof = map.prove(&store, key).unwrap();

    assert_eq!(
        EpochState::verify_snapshot_membership_at_root(
            profile.into(),
            root,
            snapshot_epoch,
            &record,
            &proof,
        ),
        Err(EpochStateError::KeyMismatch)
    );
}

#[test]
fn epoch_snapshot_membership_rejects_a_noncanonical_record() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let (snapshot, _) = EpochSnapshot::derive_genesis(
        profile,
        &stake,
        stake_store.validator_reader(),
        stake_store.position_reader(),
    )
    .unwrap();
    let initial = StateMap::new(crate::patricia::maps::EPOCH_STATE_MAP);
    let mut store = MemoryNodeStore::default();
    let key = *epoch_snapshot_map_key(snapshot.epoch()).as_bytes();
    let mut record = snapshot.encode_record();
    record.push(0);
    let update = initial
        .insert(&store, key, MapValue::new(record.clone(), 0))
        .unwrap();
    let root = update.root();
    let map = initial.apply(&update).unwrap();
    store.apply(&initial, update).unwrap();
    let proof = map.prove(&store, key).unwrap();

    assert_eq!(
        EpochState::verify_snapshot_membership_at_root(
            profile.into(),
            root,
            snapshot.epoch(),
            &record,
            &proof,
        ),
        Err(EpochStateError::Snapshot(EpochSnapshotError::Record(
            EpochSnapshotRecordError::Length
        )))
    );
}

#[test]
fn epoch_state_lookup_accepts_disjoint_snapshots_only() {
    let profile = profile();
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([71; 48]),
            consensus_public_key: [72; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: crate::test_support::validator_endpoint(72),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let snapshot = |epoch| {
        EpochSnapshot::from_committee(
            profile.into(),
            epoch,
            0,
            EpochSnapshotOrigin::Finalized {
                height: profile.epoch_rules().snapshot_source_height(epoch).unwrap(),
                cut_id: Hash384([73; 48]),
                state_root: Hash384([74; 48]),
            },
            Hash384([75; 48]),
            Hash384([76; 48]),
            &committee,
        )
        .unwrap()
    };
    let state = EpochState::empty();
    let mut store = MemoryNodeStore::default();
    let mut overlay = state.overlay(profile.into(), &store);
    let outgoing = snapshot(7);
    let incoming = snapshot(8);
    overlay.insert(outgoing.clone()).unwrap();
    overlay.insert(incoming.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state.snapshot(profile.into(), &store, 7),
        Ok(Some(outgoing))
    );
    assert_eq!(
        state.snapshot(profile.into(), &store, 8),
        Ok(Some(incoming))
    );

    let pre_activation_height = profile
        .epoch_rules()
        .cuts_per_epoch()
        .checked_mul(8)
        .unwrap()
        .checked_sub(1)
        .unwrap();
    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &store, pre_activation_height),
        Ok(())
    );
    assert_eq!(
        state.validate_for_finalized_height(profile.into(), &store, pre_activation_height - 1),
        Err(EpochStateError::UnexpectedSnapshot)
    );

    let state = EpochState::empty();
    let mut premature_store = MemoryNodeStore::default();
    let mut premature = state.overlay(profile.into(), &premature_store);
    premature.insert(snapshot(7)).unwrap();
    premature.insert(snapshot(8).extended().unwrap()).unwrap();
    let update = premature.finish().unwrap();
    let premature = state
        .apply_to_memory_store(&mut premature_store, &update)
        .unwrap();
    assert_eq!(
        premature.validate_for_finalized_height(
            profile.into(),
            &premature_store,
            pre_activation_height
        ),
        Err(EpochStateError::UnexpectedSnapshot)
    );
}

#[test]
fn epoch_state_rejects_overlapping_or_gapped_snapshot_ranges() {
    let profile = profile();
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([71; 48]),
            consensus_public_key: [72; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: crate::test_support::validator_endpoint(72),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let snapshot = |epoch| {
        EpochSnapshot::from_committee(
            profile.into(),
            epoch,
            0,
            EpochSnapshotOrigin::Finalized {
                height: profile.epoch_rules().snapshot_source_height(epoch).unwrap(),
                cut_id: Hash384([73; 48]),
                state_root: Hash384([74; 48]),
            },
            Hash384([75; 48]),
            Hash384([76; 48]),
            &committee,
        )
        .unwrap()
    };

    let state = EpochState::empty();
    let mut invalid_key_store = MemoryNodeStore::default();
    let map = crate::patricia::StateMap::new(crate::patricia::maps::EPOCH_STATE_MAP);
    let update = map
        .insert(
            &invalid_key_store,
            [0; 48],
            crate::patricia::MapValue::new(snapshot(7).encode_record(), 0),
        )
        .unwrap();
    let invalid_key_state = EpochState::from_root(update.root());
    invalid_key_store.apply(&map, update).unwrap();
    assert_eq!(
        invalid_key_state.snapshot(profile.into(), &invalid_key_store, 7),
        Err(EpochStateError::KeyMismatch)
    );

    let mut overlap_store = MemoryNodeStore::default();
    let mut overlap = state.overlay(profile.into(), &overlap_store);
    overlap.insert(snapshot(7).extended().unwrap()).unwrap();
    overlap.insert(snapshot(8)).unwrap();
    let update = overlap.finish().unwrap();
    let overlap = state
        .apply_to_memory_store(&mut overlap_store, &update)
        .unwrap();
    assert_eq!(
        overlap.snapshot(profile.into(), &overlap_store, 8),
        Err(EpochStateError::SnapshotOverlap)
    );

    let mut gap_store = MemoryNodeStore::default();
    let mut gap = state.overlay(profile.into(), &gap_store);
    gap.insert(snapshot(7)).unwrap();
    gap.insert(snapshot(9)).unwrap();
    let update = gap.finish().unwrap();
    let gap = state
        .apply_to_memory_store(&mut gap_store, &update)
        .unwrap();
    assert_eq!(
        gap.snapshot(profile.into(), &gap_store, 8),
        Err(EpochStateError::SnapshotGap)
    );
}

#[test]
fn finalized_snapshot_records_must_use_the_epoch_schedule() {
    let profile = profile();
    assert_eq!(
        EpochSnapshot::from_record(
            profile.into(),
            crate::pos::snapshot_record::DecodedSnapshotFields {
                epoch: 1,
                extension_index: 0,
                origin: EpochSnapshotOrigin::Finalized {
                    height: 0,
                    cut_id: Hash384([81; 48]),
                    state_root: Hash384([82; 48]),
                },
                validator_registry_root: Hash384([83; 48]),
                stake_state_root: Hash384([84; 48]),
                attendance_root: Hash384([87; 48]),
                validator_set_id: Hash384([85; 48]),
                total_eligible_weight: 100,
                active_weight: 100,
                quorum_weight: crate::cut::quorum_weight_for(100).unwrap(),
                member_count: 1,
                members_root: Hash384([86; 48]),
            },
        ),
        Err(EpochSnapshotError::SourceSchedule)
    );
}

#[test]
fn genesis_snapshot_is_committed_without_a_state_root_cycle() {
    let profile = profile();
    let (stake, stake_store) = stake_state();
    let state = EpochState::empty();
    let mut epoch_store = MemoryNodeStore::default();
    let update = state
        .bootstrap_genesis(
            profile.into(),
            &stake,
            &epoch_store,
            stake_store.validator_reader(),
            stake_store.position_reader(),
        )
        .unwrap();
    let state = state
        .apply_to_memory_store(&mut epoch_store, &update)
        .unwrap();
    let snapshot = state
        .snapshot(profile.into(), &epoch_store, 0)
        .unwrap()
        .unwrap();
    let genesis_state = commitment(profile, 0, &stake, state.root(), 38);
    let genesis = crate::GenesisDescriptor::new(
        profile,
        Hash384([39; 48]),
        genesis_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(snapshot.origin(), EpochSnapshotOrigin::Genesis);
    assert_eq!(
        snapshot.verify_genesis(profile.into(), genesis, genesis_state),
        Ok(())
    );
}
