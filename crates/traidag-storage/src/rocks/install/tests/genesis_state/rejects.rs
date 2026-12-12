use super::*;

#[test]
fn opens_a_fresh_store_beside_one_verified_snapshot_node_sink() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-snapshot-staging");
    let sink = path.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY);
    {
        let sink_store = RocksSnapshotStateNodeSink::create_with_mask_key(
            &sink,
            RocksSnapshotStateNodeSinkLimits::default(),
            [23; 32],
        )
        .unwrap();
        drop(sink_store);
    }
    assert!(sink.join("CURRENT").is_file());

    {
        let store = TraiDagStore::open_with_genesis_state_from_snapshot_staging(
            &path,
            profile.into(),
            &bundle,
            &nodes,
        )
        .unwrap();
        store.verify_genesis_state(profile.into(), &bundle).unwrap();
        assert!(path.join("CURRENT").is_file());
        assert!(sink.join("CURRENT").is_file());
    }

    let reopened =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    reopened
        .verify_genesis_state(profile.into(), &bundle)
        .unwrap();
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn ordinary_open_rejects_snapshot_staging_and_staged_open_rejects_extra_entries() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-snapshot-staging-layout");
    std::fs::create_dir_all(path.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY)).unwrap();

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::Storage(
            StoreError::UninitializedDirectory
        ))
    ));

    std::fs::write(path.join("unexpected"), b"not a sink").unwrap();
    assert!(matches!(
        TraiDagStore::open_with_genesis_state_from_snapshot_staging(
            &path,
            profile.into(),
            &bundle,
            &nodes
        ),
        Err(GenesisStateBootstrapError::Storage(
            StoreError::SnapshotStagingLayout
        ))
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn staged_open_rejects_an_existing_rocks_layout() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-snapshot-staging-current");
    std::fs::create_dir_all(path.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY)).unwrap();
    std::fs::write(path.join("CURRENT"), b"MANIFEST-000001\n").unwrap();

    assert!(matches!(
        TraiDagStore::open_with_genesis_state_from_snapshot_staging(
            &path,
            profile.into(),
            &bundle,
            &nodes
        ),
        Err(GenesisStateBootstrapError::Storage(
            StoreError::SnapshotStagingRocksLayout
        ))
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn staged_open_rejects_symbolic_link_roots_and_sinks() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let root_target = test_directory("genesis-state-snapshot-staging-root-target");
    let root_link = test_directory("genesis-state-snapshot-staging-root-link");
    std::fs::create_dir_all(root_target.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY)).unwrap();
    std::os::unix::fs::symlink(&root_target, &root_link).unwrap();

    assert!(matches!(
        TraiDagStore::open_with_genesis_state_from_snapshot_staging(
            &root_link,
            profile.into(),
            &bundle,
            &nodes
        ),
        Err(GenesisStateBootstrapError::Storage(
            StoreError::SnapshotStagingRoot
        ))
    ));
    std::fs::remove_file(&root_link).unwrap();
    let _ = std::fs::remove_dir_all(root_target);

    let sink_root = test_directory("genesis-state-snapshot-staging-sink-link");
    let sink_target = test_directory("genesis-state-snapshot-staging-sink-target");
    std::fs::create_dir_all(&sink_root).unwrap();
    std::fs::create_dir_all(&sink_target).unwrap();
    std::os::unix::fs::symlink(
        &sink_target,
        sink_root.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY),
    )
    .unwrap();

    assert!(matches!(
        TraiDagStore::open_with_genesis_state_from_snapshot_staging(
            &sink_root,
            profile.into(),
            &bundle,
            &nodes
        ),
        Err(GenesisStateBootstrapError::Storage(
            StoreError::SnapshotStagingLayout
        ))
    ));
    std::fs::remove_file(sink_root.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY)).unwrap();
    let _ = std::fs::remove_dir_all(sink_root);
    let _ = std::fs::remove_dir_all(sink_target);
}

#[test]
fn revalidation_rejects_a_missing_genesis_settlement_record() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-settlement-record");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let settlement = SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0)
        .unwrap()
        .record();

    store
        .db
        .delete_cf(
            &store.cf(schema::CF_STATE_VALUE).unwrap(),
            settlement.commitment().as_bytes(),
        )
        .unwrap();
    assert!(matches!(
        store.finalized_state(bundle.descriptor(), profile.into()),
        Err(FinalizedStateStoreError::SettlementStateMissing)
    ));
    assert!(matches!(
        store.verify_genesis_state(profile.into(), &bundle),
        Err(GenesisStateBootstrapError::SettlementStateMissing)
    ));
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn revalidation_rejects_a_missing_genesis_proposer_priority_record() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-priority-record");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();

    store
        .db
        .delete_cf(
            &store.cf(schema::CF_STATE_VALUE).unwrap(),
            bundle.proposer_priority_state().root().as_bytes(),
        )
        .unwrap();
    assert!(matches!(
        store.finalized_state(bundle.descriptor(), profile.into()),
        Err(FinalizedStateStoreError::ProposerPriorityStateMissing)
    ));
    assert!(matches!(
        store.verify_genesis_state(profile.into(), &bundle),
        Err(GenesisStateBootstrapError::ProposerPriorityStateMissing)
    ));
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn reopening_restores_the_missing_genesis_priority_in_a_masked_store() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-priority-restore-masked");
    let mask_key = [21; 32];
    let open = || {
        TraiDagStore::open_with_genesis_state_masked(
            &path,
            profile.into(),
            &bundle,
            &nodes,
            mask_key,
        )
        .unwrap()
    };
    let genesis = bundle.descriptor();
    let signer = bundle.committee(profile).unwrap().active()[0].consensus_public_key;
    let priority = bundle.proposer_priority_state();
    {
        let store = open();
        store
            .require_validator_signer_continuity(&signer, true)
            .unwrap();
        store
            .db
            .delete_cf(
                &store.cf(schema::CF_STATE_VALUE).unwrap(),
                priority.root().as_bytes(),
            )
            .unwrap();
    }
    {
        let store = open();
        store.verify_genesis_state(profile.into(), &bundle).unwrap();
        assert_eq!(
            store.finalized_head(genesis, profile.into()).unwrap(),
            genesis.finalized_head()
        );
        assert!(store.has_validator_signer_continuity(&signer).unwrap());
        let stored_bytes = store
            .get_value(schema::CF_STATE_VALUE, priority.root().as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(stored_bytes, priority.to_bytes());
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn reopening_checks_the_genesis_committee_before_restoring_priority() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-priority-restore-committee");
    let key = bundle.proposer_priority_state().root();
    let open = || TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes);
    let identity = crate::StoreIdentity::from_genesis(bundle.descriptor()).unwrap();
    {
        let store = open().unwrap();
        store
            .db
            .delete_cf(&store.cf(schema::CF_STATE_VALUE).unwrap(), key.as_bytes())
            .unwrap();
        store
            .db
            .delete_cf(
                &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                bundle.epoch_snapshot().committee_members_root().as_bytes(),
            )
            .unwrap();
    }
    assert!(matches!(
        open(),
        Err(GenesisStateBootstrapError::CommitteeMembers(_))
    ));
    {
        let (store, _) = TraiDagStore::open_with_identity(&path, identity).unwrap();
        assert_eq!(
            store
                .get_value(schema::CF_STATE_VALUE, key.as_bytes())
                .unwrap(),
            None
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn reopening_does_not_replace_a_present_invalid_genesis_priority() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-priority-restore-invalid");
    let key = bundle.proposer_priority_state().root();
    let open = || TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes);
    {
        let store = open().unwrap();
        store
            .db
            .put_cf(
                &store.cf(schema::CF_STATE_VALUE).unwrap(),
                key.as_bytes(),
                b"invalid",
            )
            .unwrap();
    }
    assert!(matches!(
        open(),
        Err(GenesisStateBootstrapError::ProposerPriority(_))
    ));
    let identity = crate::StoreIdentity::from_genesis(bundle.descriptor()).unwrap();
    {
        let (store, _) = TraiDagStore::open_with_identity(&path, identity).unwrap();
        assert_eq!(
            store
                .get_value(schema::CF_STATE_VALUE, key.as_bytes())
                .unwrap()
                .as_deref(),
            Some(b"invalid".as_slice())
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn revalidation_rejects_missing_or_invalid_genesis_emission_accounting() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let path = test_directory("genesis-state-emission-accounting-record");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let accounting = bundle.emission_accounting();
    let values = store.cf(schema::CF_STATE_VALUE).unwrap();

    store
        .db
        .delete_cf(&values, accounting.commitment().as_bytes())
        .unwrap();
    assert!(matches!(
        store.finalized_state(bundle.descriptor(), profile.into()),
        Err(FinalizedStateStoreError::EmissionAccountingMissing)
    ));
    assert!(matches!(
        store.verify_genesis_state(profile.into(), &bundle),
        Err(GenesisStateBootstrapError::EmissionAccountingMissing)
    ));

    store
        .db
        .put_cf(&values, accounting.commitment().as_bytes(), b"bad")
        .unwrap();
    assert!(matches!(
        store.finalized_state(bundle.descriptor(), profile.into()),
        Err(FinalizedStateStoreError::EmissionAccounting(_))
    ));
    assert!(matches!(
        store.verify_genesis_state(profile.into(), &bundle),
        Err(GenesisStateBootstrapError::EmissionAccounting(_))
    ));

    let other_chain = EmissionAccounting::new(profile.emission(), hash(99))
        .unwrap()
        .record();
    store
        .db
        .put_cf(
            &values,
            accounting.commitment().as_bytes(),
            other_chain.as_bytes(),
        )
        .unwrap();
    assert!(matches!(
        store.finalized_state(bundle.descriptor(), profile.into()),
        Err(FinalizedStateStoreError::EmissionAccountingRootMismatch)
    ));
    assert!(matches!(
        store.verify_genesis_state(profile.into(), &bundle),
        Err(GenesisStateBootstrapError::EmissionAccountingMismatch)
    ));
    drop(values);
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn rejects_genesis_overallocation_before_durable_state_write() {
    let full_allocation = profile().emission().developer_allocation_atoms();
    let (profile, bundle, nodes) =
        bundle_and_nodes_with_utxo_amount(RegistrationQueue::default().root(), full_allocation);
    let path = test_directory("genesis-state-supply-mismatch");

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::SupplyMismatch)
    ));

    {
        let db = rocksdb::DB::open_cf_descriptors(
            &schema::options(false, &path).0,
            &path,
            schema::descriptors(),
        )
        .unwrap();
        let meta = db.cf_handle(schema::CF_META).unwrap();
        let height = db.cf_handle(schema::CF_CUT_HEIGHT).unwrap();
        assert!(db.get_cf(&meta, FINALIZED_HEAD_KEY).unwrap().is_none());
        assert!(db.get_cf(&height, 0_u64.to_be_bytes()).unwrap().is_none());
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn rejects_a_noncanonical_genesis_queue_before_writing_state() {
    let (profile, bundle, nodes) = bundle_and_nodes(hash(99));
    let path = test_directory("genesis-state-queue-root");

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::QueueRoot)
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn rejects_a_nonempty_genesis_key_registry_before_writing_state() {
    let (profile, bundle, _) = bundle_and_nodes(RegistrationQueue::default().root());
    assert!(matches!(
        ensure_supported_roots(
            profile.into(),
            &bundle,
            with_key_registry_root(bundle.state(), hash(99))
        ),
        Err(GenesisStateBootstrapError::KeyRegistryRoot)
    ));
}

#[test]
fn rejects_a_noncanonical_genesis_block_status_root_before_writing_state() {
    let (profile, bundle, _) = bundle_and_nodes(RegistrationQueue::default().root());
    assert!(matches!(
        ensure_supported_roots(
            profile.into(),
            &bundle,
            with_block_status_root(bundle.state(), hash(99))
        ),
        Err(GenesisStateBootstrapError::BlockStatusRoot)
    ));
}

#[test]
fn rejects_a_noncanonical_genesis_settlement_root_before_writing_state() {
    let (profile, bundle, _) = bundle_and_nodes(RegistrationQueue::default().root());
    assert!(matches!(
        ensure_supported_roots(
            profile.into(),
            &bundle,
            with_settlement_root(bundle.state(), hash(99))
        ),
        Err(GenesisStateBootstrapError::SettlementRoot)
    ));
}

#[test]
fn bootstrap_rejects_zero_or_tampered_disabled_compute_root() {
    let (profile, bundle, _) = bundle_and_nodes(RegistrationQueue::default().root());

    for compute_root in [Hash384::ZERO, hash(99)] {
        assert!(matches!(
            ensure_supported_roots(
                profile.into(),
                &bundle,
                with_compute_root(bundle.state(), compute_root)
            ),
            Err(GenesisStateBootstrapError::ComputeRoot)
        ));
    }
}

#[test]
fn rejects_a_noncanonical_genesis_proposer_priority_root_before_writing_state() {
    let (profile, bundle, _) = bundle_and_nodes(RegistrationQueue::default().root());
    assert!(matches!(
        ensure_supported_roots(
            profile.into(),
            &bundle,
            with_proposer_priority_root(bundle.state(), hash(99)),
        ),
        Err(GenesisStateBootstrapError::ProposerPriorityRoot)
    ));
}

#[test]
fn rejects_unreachable_supplied_state_nodes() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let mut raw = Vec::new();
    raw.push((hash(99), vec![1]));
    raw.extend(nodes.nodes.iter().map(|(id, bytes)| (*id, bytes.clone())));
    let nodes = GenesisStateNodes::new(raw).unwrap();
    let path = test_directory("genesis-state-unreachable");

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::DisconnectedStateNode)
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn derives_epoch_state_nodes_only_from_the_genesis_bundle() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let mut raw: Vec<_> = nodes
        .nodes
        .iter()
        .map(|(id, bytes)| (*id, bytes.clone()))
        .collect();
    raw.extend(
        bundle
            .epoch_state_nodes()
            .map(|(id, bytes)| (id, bytes.to_vec())),
    );
    let nodes = GenesisStateNodes::new(raw).unwrap();
    let path = test_directory("genesis-state-epoch-conflict");

    assert!(matches!(
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes),
        Err(GenesisStateBootstrapError::EpochNodeConflict)
    ));
    let _ = std::fs::remove_dir_all(path);
}
