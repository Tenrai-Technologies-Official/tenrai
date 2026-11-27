use super::*;

fn active_epoch_state(
    profile: ConsensusProfile,
    state: StateCommitment,
) -> (EpochStateUpdate, ProposerPriorityState, CommitteeMembers) {
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: hash(71),
            consensus_public_key: [72; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: validator_endpoint(72),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        state.validator_registry_root(),
        state.stake_state_root(),
        &committee,
    )
    .unwrap();
    let epoch_state = EpochState::empty();
    let nodes = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(profile.into(), &nodes);
    overlay.insert(snapshot).unwrap();
    let update = overlay.finish().unwrap();
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    (update, priority, committee.members().unwrap())
}

pub(in crate::rocks) fn finalized_head(
    genesis: GenesisDescriptor,
    record: &RawCertifiedCutRecord,
) -> tenrai_traidag::DecodedFinalizedHeadRecord {
    let candidate = record.candidate();
    let commitment = candidate.commitment();
    let mut bytes = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(genesis.chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&genesis.protocol_version().to_be_bytes());
    bytes[50..58].copy_from_slice(&commitment.height().to_be_bytes());
    bytes[58..66].copy_from_slice(&commitment.pacing_slot().to_be_bytes());
    bytes[66..114].copy_from_slice(candidate.id().as_bytes());
    bytes[114..162].copy_from_slice(commitment.post_state_root().as_bytes());
    bytes[162..210].copy_from_slice(commitment.validator_set_id().as_bytes());
    bytes[210..258].copy_from_slice(genesis.params_hash().as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

pub(in crate::rocks) fn prepared_store(
    path: &PathBuf,
) -> (
    TraiDagStore,
    GenesisDescriptor,
    ConsensusProfile,
    EpochSnapshotAnchor,
) {
    let profile = profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let source_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let registration_queue = empty_registration_queue(profile);
    let availability_queue = empty_availability_queue(profile);
    let (source_daa, host_daa) = daa_records(profile, source_height);
    let mut emission = EmissionState::new(profile.emission()).unwrap();
    let mut accounting =
        EmissionAccounting::new(profile.emission(), profile.execution_rules().chain_id()).unwrap();
    for _ in 0..source_height {
        let previous = emission.clone();
        emission.next_cut_reward().unwrap();
        accounting
            .apply_schedule_successor(&previous, emission.record())
            .unwrap();
    }
    let source_emission = emission.record();
    let source_accounting = accounting.record();
    let source_base = with_daa_root(
        with_emission_accounting_root(
            with_emission_root(
                state(profile, source_height, 8),
                source_emission.commitment(),
            ),
            source_accounting.commitment(),
        ),
        source_daa.commitment(),
    );
    let (epoch_update, priority, members) = active_epoch_state(profile, source_base);
    store.put_committee_members(&members).unwrap();
    let settlement_limits = SettlementLimits::from_profile(profile).unwrap();
    let source_settlement = SettlementState::empty(settlement_limits, source_height)
        .unwrap()
        .record();
    let source_state = with_settlement_root(
        with_proposer_priority_root(
            with_epoch_state_root(source_base, epoch_update.root()),
            priority.root(),
        ),
        source_settlement.commitment(),
    );
    let source = record_with_state(genesis, source_state, 8, genesis.finalized_head().cut_id());
    let previous = emission.clone();
    emission.next_cut_reward().unwrap();
    accounting
        .apply_schedule_successor(&previous, emission.record())
        .unwrap();
    let host_emission = emission.record();
    let host_accounting = accounting.record();
    let host_base = with_daa_root(
        with_emission_accounting_root(
            with_emission_root(
                state(profile, source_height + 1, 32),
                host_emission.commitment(),
            ),
            host_accounting.commitment(),
        ),
        host_daa.commitment(),
    );
    let host_settlement = SettlementState::empty(settlement_limits, source_height + 1)
        .unwrap()
        .record();
    let host_state = with_settlement_root(
        with_proposer_priority_root(
            with_epoch_state_root(host_base, epoch_update.root()),
            priority.root(),
        ),
        host_settlement.commitment(),
    );
    let host = record_with_state(genesis, host_state, 32, source.cut_id());
    let source_state = source.candidate().state();
    let host_state = host.candidate().state();
    let finalized = finalized_head(genesis, &host);
    let anchor = EpochSnapshotAnchor::new(
        1,
        host_state.height(),
        host.cut_id(),
        host_state.root(),
        host_state.epoch_state_root(),
        EpochSnapshotAnchorOrigin::Finalized(FinalizedEpochSnapshotSource::new(
            source_state.height(),
            source.cut_id(),
            source_state.root(),
        )),
    );

    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    for (node_id, node) in epoch_update.nodes() {
        batch.put_cf(
            &store.cf(schema::CF_STATE_NODE).unwrap(),
            node_id.as_bytes(),
            node,
        );
    }
    for settlement in [&source_settlement, &host_settlement] {
        batch.put_cf(
            &store.cf(schema::CF_STATE_VALUE).unwrap(),
            settlement.commitment().as_bytes(),
            settlement.to_bytes(),
        );
    }
    batch.put_cf(
        &store.cf(schema::CF_STATE_VALUE).unwrap(),
        registration_queue.root().as_bytes(),
        registration_queue.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_STATE_VALUE).unwrap(),
        availability_queue
            .root()
            .expect("an empty availability queue has a root")
            .as_bytes(),
        availability_queue.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_STATE_VALUE).unwrap(),
        priority.root().as_bytes(),
        priority.to_bytes(),
    );
    for accounting in [&source_accounting, &host_accounting] {
        batch.put_cf(
            &store.cf(schema::CF_STATE_VALUE).unwrap(),
            accounting.commitment().as_bytes(),
            accounting.as_bytes(),
        );
    }
    for daa in [source_daa, host_daa] {
        batch.put_cf(
            &store.cf(schema::CF_DAA_STATE).unwrap(),
            daa.commitment().as_bytes(),
            daa.as_bytes(),
        );
    }
    for (record, emission) in [(&source, source_emission), (&host, host_emission)] {
        let state = record.candidate().state();
        let cut_id = record.cut_id();
        batch.put_cf(
            &store.cf(schema::CF_CUT).unwrap(),
            cut_id.as_bytes(),
            record.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            state.height().to_be_bytes(),
            cut_id.as_bytes(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            cut_id.as_bytes(),
            state.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
            cut_id.as_bytes(),
            finalized_head(genesis, record).encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_EMISSION_STATE).unwrap(),
            emission.commitment().as_bytes(),
            emission.as_bytes(),
        );
    }
    store.write_sync(batch).unwrap();
    (store, genesis, profile, anchor)
}

#[test]
fn epoch_snapshot_index_round_trips_and_survives_restart() {
    let path = test_directory("epoch-snapshot-round-trip");
    let (store, genesis, profile, anchor) = prepared_store(&path);

    store
        .persist_epoch_snapshot_anchor(genesis, profile.into(), anchor)
        .unwrap();
    store
        .persist_epoch_snapshot_anchor(genesis, profile.into(), anchor)
        .unwrap();
    assert_eq!(
        store
            .load_epoch_snapshot_by_epoch(genesis, profile.into(), anchor.epoch())
            .unwrap(),
        Some(anchor)
    );
    assert_eq!(
        store
            .load_epoch_snapshot_by_cut(genesis, profile.into(), anchor.finalized_cut_id())
            .unwrap(),
        Some(anchor)
    );
    drop(store);

    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(
        reopened
            .load_epoch_snapshot_by_epoch(genesis, profile.into(), anchor.epoch())
            .unwrap(),
        Some(anchor)
    );
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn resolver_uses_the_epoch_state_after_its_transition_host() {
    let path = test_directory("epoch-snapshot-resolver-successor");
    let profile = profile();
    let genesis_state = state(profile, 0, 5);
    let genesis = GenesisDescriptor::new(profile, hash(6), genesis_state.root(), hash(7)).unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let source_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (stake, mut state_nodes) = rebuildable_stake_state(profile);
    let source_state = with_pos_state_roots(state(profile, source_height, 8), &stake);
    let source = record_with_state(genesis, source_state, 8, genesis.finalized_head().cut_id());
    let (epoch_state, members) = frozen_epoch_state(profile, &source, &stake, &state_nodes);
    store.put_committee_members(&members).unwrap();
    let epoch_root = epoch_state.root();
    let host_state = with_epoch_state_root(
        with_pos_state_roots(state(profile, source_height + 1, 32), &stake),
        epoch_root,
    );
    let host = record_with_state(genesis, host_state, 32, source.cut_id());
    let successor_state = with_epoch_state_root(
        with_pos_state_roots(state(profile, source_height + 2, 33), &stake),
        epoch_root,
    );
    let successor = record_with_state(genesis, successor_state, 33, host.cut_id());

    let mut batch = WriteBatch::default();
    let finalized = finalized_head(genesis, &successor);
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    for record in [&source, &host, &successor] {
        let state = record.candidate().state();
        let cut_id = record.cut_id();
        batch.put_cf(
            &store.cf(schema::CF_CUT).unwrap(),
            cut_id.as_bytes(),
            record.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            state.height().to_be_bytes(),
            cut_id.as_bytes(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            cut_id.as_bytes(),
            state.encode(),
        );
        batch.put_cf(
            &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
            cut_id.as_bytes(),
            finalized_head(genesis, record).encode(),
        );
    }
    state_nodes.extend(
        epoch_state
            .nodes()
            .map(|(node_id, node)| (node_id, node.to_vec())),
    );
    for (node_id, node) in state_nodes {
        batch.put_cf(
            &store.cf(schema::CF_STATE_NODE).unwrap(),
            node_id.as_bytes(),
            &node,
        );
    }
    store.write_sync(batch).unwrap();

    let genesis_resolved =
        ResolvedFinalizedState::new(profile.into(), genesis.finalized_head(), genesis_state)
            .unwrap();
    let previous = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::from_candidate(successor.candidate()),
        successor_state,
    )
    .unwrap();
    let request = EpochSnapshotRequest::new(profile.into(), previous).unwrap();
    assert_eq!(request.expected_epoch(), 1);
    assert_eq!(request.epoch_state_root(), epoch_root);

    let resolver =
        RocksEpochSnapshotResolver::new(&store, profile.into(), genesis, genesis_resolved).unwrap();
    let resolution = resolver.resolve(request).unwrap().unwrap();
    assert_eq!(resolution.snapshot().source_cut_id(), Some(source.cut_id()));
    assert!(
        request
            .require_committee(profile.into(), genesis, &resolution)
            .is_ok()
    );

    let evidence_height = successor_state.height() + 1;
    assert!(
        RocksEvidenceCommitteeResolver::new(
            &store,
            profile.into(),
            genesis,
            previous,
            evidence_height + 1,
        )
        .is_err()
    );
    let evidence_resolver = RocksEvidenceCommitteeResolver::new(
        &store,
        profile.into(),
        genesis,
        previous,
        evidence_height,
    )
    .unwrap();
    let evidence = evidence_resolver
        .resolve_evidence_committee(evidence_height)
        .unwrap()
        .unwrap();
    assert_eq!(
        evidence.committee().validator_set_id(),
        resolution.snapshot().committee().validator_set_id()
    );

    // Evidence-window membership is durable snapshot material, not a rebuildable cache.
    let members_root = members.root().unwrap();
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            members_root.as_bytes(),
        )
        .unwrap();
    let missing_members = RocksEvidenceCommitteeResolver::new(
        &store,
        profile.into(),
        genesis,
        previous,
        evidence_height,
    );
    let missing_members = missing_members.unwrap();
    assert!(matches!(
        missing_members.resolve_evidence_committee(evidence_height),
        Err(EvidenceCommitteeResolverError::Unavailable)
    ));
    assert!(matches!(
        store.committee_members(profile.into(), members_root),
        Err(CommitteeMembersStoreError::Missing)
    ));

    store.put_committee_members(&members).unwrap();
    drop(resolver);
    drop(store);

    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let restarted = RocksEvidenceCommitteeResolver::new(
        &reopened,
        profile.into(),
        genesis,
        previous,
        evidence_height,
    )
    .unwrap();
    assert!(
        restarted
            .resolve_evidence_committee(evidence_height)
            .unwrap()
            .is_some()
    );
    assert!(
        reopened
            .committee_members(profile.into(), members_root)
            .is_ok()
    );

    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn resolver_accepts_an_extended_genesis_snapshot_for_a_covered_epoch() {
    let path = test_directory("epoch-snapshot-resolver-genesis-extension");
    let profile = profile();
    let genesis_state = state(profile, 0, 5);
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: hash(81),
            consensus_public_key: [82; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: validator_endpoint(82),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let genesis = GenesisDescriptor::new(
        profile,
        hash(6),
        genesis_state.root(),
        committee.validator_set_id(),
    )
    .unwrap();
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        1,
        EpochSnapshotOrigin::Genesis,
        genesis_state.validator_registry_root(),
        genesis_state.stake_state_root(),
        &committee,
    )
    .unwrap();
    let epoch_state = EpochState::empty();
    let nodes = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(profile.into(), &nodes);
    overlay.insert(snapshot).unwrap();
    let epoch_update = overlay.finish().unwrap();
    let members = committee.members().unwrap();
    store.put_committee_members(&members).unwrap();

    let mut batch = WriteBatch::default();
    for (node_id, node) in epoch_update.nodes() {
        batch.put_cf(
            &store.cf(schema::CF_STATE_NODE).unwrap(),
            node_id.as_bytes(),
            node,
        );
    }
    store.write_sync(batch).unwrap();

    let predecessor_height = profile.epoch_rules().cuts_per_epoch() - 1;
    let predecessor_state =
        with_epoch_state_root(state(profile, predecessor_height, 5), epoch_update.root());
    let predecessor = record_with_state(
        genesis,
        predecessor_state,
        8,
        genesis.finalized_head().cut_id(),
    );
    let previous = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::from_candidate(predecessor.candidate()),
        predecessor_state,
    )
    .unwrap();
    let request = EpochSnapshotRequest::new(profile.into(), previous).unwrap();
    assert_eq!(request.expected_epoch(), 1);

    let genesis_resolved =
        ResolvedFinalizedState::new(profile.into(), genesis.finalized_head(), genesis_state)
            .unwrap();
    let resolver =
        RocksEpochSnapshotResolver::new(&store, profile.into(), genesis, genesis_resolved).unwrap();
    let resolution = resolver.resolve(request).unwrap().unwrap();

    assert_eq!(resolution.snapshot().epoch(), 0);
    assert_eq!(resolution.snapshot().extension_index(), 1);
    assert!(resolution.snapshot().covers(request.expected_epoch()));
    assert!(
        request
            .require_committee(profile.into(), genesis, &resolution)
            .is_ok()
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn root_or_schedule_mismatch_never_creates_an_index_entry() {
    let path = test_directory("epoch-snapshot-binding");
    let (store, genesis, profile, anchor) = prepared_store(&path);
    let wrong_root = EpochSnapshotAnchor::new(
        anchor.epoch(),
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        anchor.finalized_state_root(),
        hash(99),
        anchor.origin(),
    );
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), wrong_root),
        Err(EpochSnapshotStoreError::EpochStateRoot)
    ));
    let wrong_epoch = EpochSnapshotAnchor::new(
        anchor.epoch() + 1,
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        anchor.finalized_state_root(),
        anchor.epoch_state_root(),
        anchor.origin(),
    );
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), wrong_epoch),
        Err(EpochSnapshotStoreError::EpochSchedule)
    ));
    let EpochSnapshotAnchorOrigin::Finalized(source) = anchor.origin() else {
        unreachable!("fixture uses a finalized snapshot source");
    };
    let wrong_source = EpochSnapshotAnchor::new(
        anchor.epoch(),
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        anchor.finalized_state_root(),
        anchor.epoch_state_root(),
        EpochSnapshotAnchorOrigin::Finalized(FinalizedEpochSnapshotSource::new(
            source.height() + 1,
            source.cut_id(),
            source.state_root(),
        )),
    );
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), wrong_source),
        Err(EpochSnapshotStoreError::SourceHeight)
    ));
    assert_eq!(
        store
            .load_epoch_snapshot_by_epoch(genesis, profile.into(), anchor.epoch())
            .unwrap(),
        None
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn genesis_origin_is_left_to_the_genesis_state_path() {
    let path = test_directory("epoch-snapshot-genesis-origin");
    let (store, genesis, profile, anchor) = prepared_store(&path);
    let genesis_origin = EpochSnapshotAnchor::new(
        anchor.epoch(),
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        anchor.finalized_state_root(),
        anchor.epoch_state_root(),
        EpochSnapshotAnchorOrigin::Genesis,
    );

    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), genesis_origin),
        Err(EpochSnapshotStoreError::GenesisOrigin)
    ));
    let finalized_epoch_zero = EpochSnapshotAnchor::new(
        0,
        anchor.finalized_height(),
        anchor.finalized_cut_id(),
        anchor.finalized_state_root(),
        anchor.epoch_state_root(),
        anchor.origin(),
    );
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), finalized_epoch_zero),
        Err(EpochSnapshotStoreError::GenesisOrigin)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn incomplete_or_tampered_index_fails_closed() {
    let path = test_directory("epoch-snapshot-incomplete");
    let (store, genesis, profile, anchor) = prepared_store(&path);
    let index = store.cf(schema::CF_INDEX_META).unwrap();
    let mut by_cut = b"epoch-snapshot/cut/".to_vec();
    by_cut.extend_from_slice(anchor.finalized_cut_id().as_bytes());
    store.db.put_cf(&index, by_cut, anchor.encode()).unwrap();
    assert!(matches!(
        store.load_epoch_snapshot_by_cut(genesis, profile.into(), anchor.finalized_cut_id()),
        Err(EpochSnapshotStoreError::IncompleteIndex)
    ));
    drop(index);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn snapshot_provenance_requires_a_matching_verified_finality_marker() {
    let path = test_directory("epoch-snapshot-verified-finality");
    let (store, genesis, profile, anchor) = prepared_store(&path);
    let EpochSnapshotAnchorOrigin::Finalized(source) = anchor.origin() else {
        unreachable!("fixture uses a finalized snapshot source");
    };
    let markers = store.cf(schema::CF_VERIFIED_FINALITY).unwrap();

    store
        .db
        .delete_cf(&markers, source.cut_id().as_bytes())
        .unwrap();
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), anchor),
        Err(EpochSnapshotStoreError::FinalizedVerificationMissing)
    ));

    store
        .db
        .put_cf(&markers, source.cut_id().as_bytes(), b"malformed")
        .unwrap();
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), anchor),
        Err(EpochSnapshotStoreError::FinalizedVerificationMalformed)
    ));

    let host_marker = store
        .db
        .get_cf(&markers, anchor.finalized_cut_id().as_bytes())
        .unwrap()
        .unwrap();
    store
        .db
        .put_cf(&markers, source.cut_id().as_bytes(), host_marker)
        .unwrap();
    assert!(matches!(
        store.persist_epoch_snapshot_anchor(genesis, profile.into(), anchor),
        Err(EpochSnapshotStoreError::FinalizedVerificationMismatch)
    ));

    drop(markers);
    drop(store);
    remove_test_directory(path);
}
