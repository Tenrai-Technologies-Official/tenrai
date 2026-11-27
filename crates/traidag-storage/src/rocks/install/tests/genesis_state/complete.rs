use super::*;

const GENESIS_SELF_BOND_ATOMS: u128 = 100;

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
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

pub(super) fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn bundle_and_nodes(
    queue_root: Hash384,
) -> (ConsensusProfile, GenesisStateBundle, GenesisStateNodes) {
    let unspent_allocation = profile()
        .emission()
        .developer_allocation_atoms()
        .checked_sub(GENESIS_SELF_BOND_ATOMS)
        .unwrap();
    bundle_and_nodes_with_utxo_amount(queue_root, unspent_allocation)
}

pub(super) fn bundle_and_nodes_with_utxo_amount(
    queue_root: Hash384,
    utxo_amount: u128,
) -> (ConsensusProfile, GenesisStateBundle, GenesisStateNodes) {
    let (profile, bundle, nodes, _) = funded_genesis(queue_root, utxo_amount, 0);
    (profile, bundle, nodes)
}

/// The seed that owns funded genesis output `index`.
pub(in crate::rocks::install::genesis_state) fn genesis_spender(index: u32) -> MlDsa65KeygenSeed {
    let mut seed = [0_u8; 32];
    seed[..4].copy_from_slice(&index.to_be_bytes());
    seed[4] = 0x6b;
    MlDsa65KeygenSeed::from_bytes(seed)
}

/// Splits the developer allocation into `funded` outputs plus a remainder.
pub(in crate::rocks::install::genesis_state) fn funded_genesis(
    queue_root: Hash384,
    utxo_amount: u128,
    funded: u32,
) -> (
    ConsensusProfile,
    GenesisStateBundle,
    GenesisStateNodes,
    Vec<UtxoRecord>,
) {
    let profile = profile();
    let lock = SpendLock::key_mldsa65([5; 40]).unwrap();
    let signer = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let mut reader = TestNodeReader::default();
    let mut supplied = Vec::new();

    let per_output = if funded == 0 {
        0
    } else {
        utxo_amount / (u128::from(funded) + 1)
    };
    let remainder = utxo_amount - per_output * u128::from(funded);

    let mut utxo = UtxoMap::empty();
    let mut funded_records = Vec::with_capacity(funded as usize);
    let mut records = vec![
        UtxoRecord::new(
            OutPoint {
                transaction_id: hash(6),
                output_index: 0,
            },
            remainder,
            lock,
            0,
            UtxoSource::Genesis,
        )
        .unwrap(),
    ];
    for index in 0..funded {
        let mut transaction_id = [0_u8; 48];
        transaction_id[..4].copy_from_slice(&index.to_be_bytes());
        transaction_id[47] = 0x6b;
        let record = UtxoRecord::new(
            OutPoint {
                transaction_id: Hash384(transaction_id),
                output_index: 0,
            },
            per_output,
            SpendLock::for_mldsa65(genesis_spender(index).public_key().as_bytes()),
            0,
            UtxoSource::Genesis,
        )
        .unwrap();
        funded_records.push(record);
        records.push(record);
    }

    for record in &records {
        let update = utxo.insert(&reader, *record).unwrap();
        utxo = utxo.apply(&update).unwrap();
        let nodes: Vec<_> = update
            .nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        reader.insert_all(&nodes);
        supplied.extend(nodes);
    }

    let position_id = hash(7);
    let position_index = initial_validator_position_index_update(
        &reader,
        hash(8),
        position_id,
        profile
            .epoch_snapshot_limits()
            .max_positions_per_validator(),
    )
    .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        hash(8),
        lock,
        0,
        0,
        signer.public_key().to_bytes(),
        validator_endpoint(9),
        position_id,
        position_index.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        lock,
        SpendLock::key_mldsa65([10; 40]).unwrap(),
        validator.validator_id(),
        validator.penalty_generation(),
        GENESIS_SELF_BOND_ATOMS,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let stake = PosState::empty();
    let index_reader = tenrai_traidag::ordered_index::OrderedIndexMemoryNodeStore::default();
    let mut overlay = stake.overlay(&reader, &reader, &index_reader);
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay.finish().unwrap();
    let stake = stake.apply(&update).unwrap();
    let nodes: Vec<_> = position_index
        .nodes()
        .chain(update.validator_nodes().chain(update.stake_nodes()))
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    reader.insert_all(&nodes);
    supplied.extend(nodes);

    let (snapshot, members) =
        EpochSnapshot::derive_genesis(profile, &stake, &reader, &reader).unwrap();
    let epoch_state = EpochState::empty();
    let mut overlay = epoch_state.overlay(profile.into(), &reader);
    overlay.insert(snapshot.clone()).unwrap();
    let epoch_update = overlay.finish().unwrap();
    let epoch_state = epoch_state.apply(&epoch_update).unwrap();

    let daa_state = DaaControllerStateRecord::from_state(
        DaaControllerState::new(
            profile.daa(),
            profile.admission(),
            profile.controller_segment_id(),
            0,
        )
        .unwrap(),
    );
    let state = StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        utxo.commitment(&reader).unwrap(),
        queue_root,
        tenrai_traidag::AvailabilityQueue::empty_root(),
        BlockStatus::empty().root(),
        stake.validator_registry_root(),
        KeyRegistry::empty().root(),
        stake.stake_state_root(),
        stake.pending_exit_root(),
        canonical_genesis_proposer_priority_state(
            &snapshot
                .resolve_committee(profile.into(), &members)
                .unwrap(),
        )
        .unwrap()
        .root(),
        epoch_state.root(),
        EmissionState::new(profile.emission()).unwrap().commitment(),
        canonical_genesis_emission_accounting(profile)
            .unwrap()
            .commitment(),
        daa_state.commitment(),
        canonical_genesis_settlement_root(profile).unwrap(),
        disabled_compute_root(),
        profile.params_hash(),
    );
    let descriptor = GenesisDescriptor::new(
        profile,
        hash(11),
        state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    let bundle = GenesisStateBundle::new(
        profile,
        descriptor.genesis_id(),
        descriptor,
        state,
        daa_state,
        snapshot,
        members,
    )
    .unwrap();
    assert_eq!(bundle.epoch_state_update().root(), epoch_update.root());
    (
        profile,
        bundle,
        GenesisStateNodes::new(supplied).unwrap(),
        funded_records,
    )
}

pub(super) fn with_key_registry_root(
    state: StateCommitment,
    key_registry_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        key_registry_root,
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

pub(super) fn with_compute_root(state: StateCommitment, compute_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        compute_root,
        state.params_hash(),
    )
}

pub(super) fn with_block_status_root(
    state: StateCommitment,
    block_status_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        block_status_root,
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

pub(super) fn with_settlement_root(
    state: StateCommitment,
    settlement_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        settlement_root,
        state.compute_root(),
        state.params_hash(),
    )
}

pub(super) fn with_proposer_priority_root(
    state: StateCommitment,
    proposer_priority_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        proposer_priority_root,
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

#[test]
fn installs_and_reopens_a_complete_height_zero_state() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let expected_nodes = nodes.len() + bundle.epoch_state_nodes().count();
    let path = test_directory("genesis-state-atomic");
    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        store.verify_genesis_state(profile.into(), &bundle).unwrap();
        {
            let finalized = store
                .finalized_state(bundle.descriptor(), profile.into())
                .unwrap();
            assert_eq!(
                finalized.emission_record().unwrap(),
                bundle.emission_state()
            );
            assert_eq!(
                finalized.emission_accounting_record().unwrap(),
                bundle.emission_accounting()
            );
            assert_eq!(
                finalized.emission_accounting().unwrap().record(),
                bundle.emission_accounting()
            );
            assert_eq!(finalized.daa_record().unwrap(), bundle.daa_state());
            assert_eq!(finalized.emission_state().unwrap().height(), 0);
            assert_eq!(
                finalized.settlement_state().unwrap().root(),
                bundle.state().settlement_root()
            );
            assert_eq!(
                finalized.proposer_priority_state().unwrap(),
                bundle.proposer_priority_state().clone()
            );
        }

        let cut_id = bundle.descriptor().finalized_head().cut_id();
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
                    0_u64.to_be_bytes()
                )
                .unwrap(),
            Some(cut_id.as_bytes().to_vec())
        );
        assert_eq!(
            store
                .db
                .get_cf(&store.cf(schema::CF_CUT_STATE).unwrap(), cut_id.as_bytes())
                .unwrap(),
            Some(bundle.state().encode().to_vec())
        );
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_DAA_STATE).unwrap(),
                    bundle.daa_state().commitment().as_bytes()
                )
                .unwrap(),
            Some(bundle.daa_state().as_bytes().to_vec())
        );
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_EMISSION_STATE).unwrap(),
                    bundle.emission_state().commitment().as_bytes(),
                )
                .unwrap(),
            Some(bundle.emission_state().as_bytes().to_vec())
        );
        let accounting = bundle.emission_accounting();
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_STATE_VALUE).unwrap(),
                    accounting.commitment().as_bytes(),
                )
                .unwrap(),
            Some(accounting.as_bytes().to_vec())
        );
        let settlement =
            SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0)
                .unwrap()
                .record();
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_STATE_VALUE).unwrap(),
                    settlement.commitment().as_bytes(),
                )
                .unwrap(),
            Some(settlement.to_bytes().to_vec())
        );
        let priority = bundle.proposer_priority_state();
        assert_eq!(
            store
                .db
                .get_cf(
                    &store.cf(schema::CF_STATE_VALUE).unwrap(),
                    priority.root().as_bytes(),
                )
                .unwrap(),
            Some(priority.to_bytes())
        );
        assert_eq!(
            store
                .db
                .iterator_cf(
                    &store.cf(schema::CF_STATE_NODE).unwrap(),
                    rocksdb::IteratorMode::Start,
                )
                .count(),
            expected_nodes
        );
        assert_eq!(
            store
                .db
                .get_cf(&store.cf(schema::CF_META).unwrap(), FINALIZED_HEAD_KEY)
                .unwrap(),
            Some(bundle.descriptor().head_record().to_vec())
        );
    }

    {
        let reopened =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        reopened
            .verify_genesis_state(profile.into(), &bundle)
            .unwrap();
    }
    let _ = std::fs::remove_dir_all(path);
}
