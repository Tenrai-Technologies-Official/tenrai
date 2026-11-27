use super::epoch_snapshot_tests::{bench_profile, finalized_head, hash, record_with_state, state};
use super::{TraiDagStore, install::FINALIZED_HEAD_KEY, schema};
use crate::rocks::test_support::{remove_test_directory, test_directory, validator_endpoint};
use crate::{CommitteeMembersStoreError, RawCertifiedCutRecord};
use rocksdb::WriteBatch;
use std::path::PathBuf;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_traidag::patricia::MemoryNodeStore;
use tenrai_traidag::pos::initial_validator_position_index_update;
use tenrai_traidag::{
    CommitteeMembers, ConsensusProfile, EpochSnapshot, EpochState, GenesisDescriptor, PosState,
    ResolvedFinalizedState, StakePositionKind, StakePositionLifecycle, StakePositionRecord,
    StateCommitment, ValidatorLifecycle, ValidatorRecord,
};

const MEMBERS: u8 = 6;

struct Fixture {
    genesis: GenesisDescriptor,
    profile: ConsensusProfile,
    source_height: u64,
    source: RawCertifiedCutRecord,
    snapshot: EpochSnapshot,
    members: CommitteeMembers,
    epoch_state_root: Hash384,
    nodes: Vec<(Hash384, Vec<u8>)>,
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn stake_state(profile: ConsensusProfile) -> (PosState, Vec<(Hash384, Vec<u8>)>) {
    let state = PosState::empty();
    let empty = node_reader(&[]);
    let index_reader = tenrai_traidag::ordered_index::OrderedIndexMemoryNodeStore::default();
    let mut overlay = state.overlay(&empty, &empty, &index_reader);
    let mut position_index_nodes = Vec::new();
    for member in 0..MEMBERS {
        let position_id = Hash384([100 + member; 48]);
        let validator_id = Hash384([120 + member; 48]);
        let position_index = initial_validator_position_index_update(
            &empty,
            validator_id,
            position_id,
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
        )
        .unwrap();
        let validator = ValidatorRecord::new_with_position_index(
            validator_id,
            lock(140 + member),
            0,
            0,
            [160 + member; MLDSA65_PUBLIC_KEY_BYTES],
            validator_endpoint(160 + member),
            position_id,
            position_index.root(),
            ValidatorLifecycle::Eligible,
            0,
            None,
        )
        .unwrap();
        let position = StakePositionRecord::new(
            position_id,
            validator.owner_lock(),
            lock(180 + member),
            validator.validator_id(),
            validator.penalty_generation(),
            100,
            0,
            StakePositionKind::SelfBond,
            StakePositionLifecycle::Bonded,
        )
        .unwrap();
        overlay.insert_validator(validator).unwrap();
        overlay
            .insert_position(
                position,
                tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
            )
            .unwrap();
        position_index_nodes.extend(
            position_index
                .nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
    }
    let update = overlay.finish().unwrap();
    let mut nodes = position_index_nodes;
    nodes.extend(
        update
            .validator_nodes()
            .chain(update.stake_nodes())
            .map(|(id, bytes)| (id, bytes.to_vec())),
    );
    (state.apply(&update).unwrap(), nodes)
}

fn with_pos_roots(
    base: StateCommitment,
    validator_registry_root: Hash384,
    stake_state_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        base.protocol_version(),
        base.height(),
        base.utxo(),
        base.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        base.block_status_root(),
        validator_registry_root,
        base.key_registry_root(),
        stake_state_root,
        base.pending_exit_root(),
        base.proposer_priority_root(),
        base.epoch_state_root(),
        base.emission_root(),
        base.emission_accounting_root(),
        base.daa_root(),
        base.settlement_root(),
        base.compute_root(),
        base.params_hash(),
    )
}

fn with_epoch_root(base: StateCommitment, epoch_state_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        base.protocol_version(),
        base.height(),
        base.utxo(),
        base.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        base.block_status_root(),
        base.validator_registry_root(),
        base.key_registry_root(),
        base.stake_state_root(),
        base.pending_exit_root(),
        base.proposer_priority_root(),
        epoch_state_root,
        base.emission_root(),
        base.emission_accounting_root(),
        base.daa_root(),
        base.settlement_root(),
        base.compute_root(),
        base.params_hash(),
    )
}

fn fixture() -> Fixture {
    let profile = bench_profile();
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let source_height = profile.epoch_rules().snapshot_source_height(1).unwrap();
    let (stake, mut nodes) = stake_state(profile);

    let source_state = with_pos_roots(
        state(profile, source_height, 8),
        stake.validator_registry_root(),
        stake.stake_state_root(),
    );
    let source = record_with_state(genesis, source_state, 8, genesis.finalized_head().cut_id());

    let reader = node_reader(&nodes);
    let resolved = ResolvedFinalizedState::new(
        profile.into(),
        tenrai_traidag::FinalizedHead::from_candidate(source.candidate()),
        source.candidate().state(),
    )
    .unwrap();
    let (snapshot, members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        resolved,
        &stake,
        &reader,
        &reader,
        &reader,
        1,
    )
    .unwrap();

    let epoch_state = EpochState::empty();
    let epoch_nodes = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(profile.into(), &epoch_nodes);
    overlay.insert(snapshot.clone()).unwrap();
    let update = overlay.finish().unwrap();
    nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));

    Fixture {
        genesis,
        profile,
        source_height,
        source,
        snapshot,
        members,
        epoch_state_root: update.root(),
        nodes,
    }
}

struct SliceReader<'a> {
    nodes: &'a [(Hash384, Vec<u8>)],
}

impl tenrai_traidag::patricia::NodeReader for SliceReader<'_> {
    fn read_node(
        &self,
        id: Hash384,
    ) -> Result<Option<Vec<u8>>, tenrai_traidag::patricia::MapError> {
        Ok(self
            .nodes
            .iter()
            .find(|(node, _)| *node == id)
            .map(|(_, bytes)| bytes.clone()))
    }
}

fn node_reader(nodes: &[(Hash384, Vec<u8>)]) -> SliceReader<'_> {
    SliceReader { nodes }
}

fn build_store(path: &PathBuf, fixture: &Fixture, store_members: bool) -> TraiDagStore {
    let store = TraiDagStore::open_with_genesis(path, fixture.genesis).unwrap();
    let host_state = with_epoch_root(
        with_pos_roots(
            state(fixture.profile, fixture.source_height + 1, 32),
            fixture.snapshot.validator_registry_root(),
            fixture.snapshot.stake_state_root(),
        ),
        fixture.epoch_state_root,
    );
    let host = record_with_state(fixture.genesis, host_state, 32, fixture.source.cut_id());

    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized_head(fixture.genesis, &host).encode(),
    );
    for (id, bytes) in &fixture.nodes {
        batch.put_cf(
            &store.cf(schema::CF_STATE_NODE).unwrap(),
            id.as_bytes(),
            bytes,
        );
    }
    for record in [&fixture.source, &host] {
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
            finalized_head(fixture.genesis, record).encode(),
        );
    }
    store.write_sync(batch).unwrap();

    if store_members {
        store.put_committee_members(&fixture.members).unwrap();
    }
    store
}

fn members_object(store: &TraiDagStore, root: Hash384) -> Option<Vec<u8>> {
    store
        .db
        .get_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            root.as_bytes(),
        )
        .unwrap()
}

#[test]
fn a_pruned_node_rebuilds_the_committee_an_archive_node_still_holds() {
    let fixture = fixture();
    let archive_path = test_directory("retention-archive");
    let pruned_path = test_directory("retention-pruned");
    {
        let archive = build_store(&archive_path, &fixture, true);
        let pruned = build_store(&pruned_path, &fixture, false);
        let root = fixture.snapshot.committee_members_root();

        assert!(members_object(&archive, root).is_some());
        assert!(members_object(&pruned, root).is_none());
        assert!(matches!(
            pruned.committee_members(fixture.profile.into(), root),
            Err(CommitteeMembersStoreError::Missing)
        ));

        let from_archive = archive
            .resolve_committee_members(fixture.genesis, fixture.profile.into(), &fixture.snapshot)
            .unwrap();
        let from_pruned = pruned
            .resolve_committee_members(fixture.genesis, fixture.profile.into(), &fixture.snapshot)
            .unwrap();

        assert_eq!(from_archive, fixture.members);
        assert_eq!(from_pruned, fixture.members);
        assert_eq!(from_pruned.root().unwrap(), root);
        assert_eq!(
            members_object(&pruned, root),
            members_object(&archive, root),
            "the rebuilt object must be byte-identical to the retained one"
        );

        let archive_committee = fixture
            .snapshot
            .resolve_committee(fixture.profile.into(), &from_archive)
            .unwrap();
        let pruned_committee = fixture
            .snapshot
            .resolve_committee(fixture.profile.into(), &from_pruned)
            .unwrap();
        assert_eq!(
            archive_committee.validator_set_id(),
            pruned_committee.validator_set_id()
        );
        assert_eq!(
            archive_committee.quorum_weight(),
            pruned_committee.quorum_weight()
        );
    }
    remove_test_directory(archive_path);
    remove_test_directory(pruned_path);
}

#[test]
fn an_extended_epoch_reuses_the_same_membership_on_both_roles() {
    let fixture = fixture();
    let archive_path = test_directory("retention-extend-archive");
    let pruned_path = test_directory("retention-extend-pruned");
    {
        let archive = build_store(&archive_path, &fixture, true);
        let pruned = build_store(&pruned_path, &fixture, false);

        let mut extended = fixture.snapshot.clone();
        for _ in 0..3 {
            extended = extended.extended().unwrap();
            assert_eq!(
                extended.committee_members_root(),
                fixture.snapshot.committee_members_root()
            );

            let rebuilt = pruned
                .resolve_committee_members(fixture.genesis, fixture.profile.into(), &extended)
                .unwrap();
            assert_eq!(rebuilt, fixture.members);
            assert_eq!(
                members_object(&pruned, extended.committee_members_root()),
                members_object(&archive, extended.committee_members_root())
            );
        }

        assert_eq!(
            pruned
                .db
                .iterator_cf(
                    &pruned.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                    rocksdb::IteratorMode::Start
                )
                .count(),
            1,
            "extensions must not introduce a second membership object"
        );
    }
    remove_test_directory(archive_path);
    remove_test_directory(pruned_path);
}

#[test]
fn a_rebuilt_membership_survives_a_reopen() {
    let fixture = fixture();
    let path = test_directory("retention-reopen");
    let root = fixture.snapshot.committee_members_root();
    {
        let pruned = build_store(&path, &fixture, false);
        pruned
            .resolve_committee_members(fixture.genesis, fixture.profile.into(), &fixture.snapshot)
            .unwrap();
    }
    {
        let reopened = TraiDagStore::open_with_genesis(&path, fixture.genesis).unwrap();
        assert_eq!(
            reopened
                .committee_members(fixture.profile.into(), root)
                .unwrap(),
            fixture.members
        );
        assert_eq!(
            members_object(&reopened, root).unwrap(),
            fixture.members.encode()
        );
    }
    remove_test_directory(path);
}

#[test]
fn a_corrupted_local_object_is_rebuilt_rather_than_trusted() {
    let fixture = fixture();
    let path = test_directory("retention-corrupt");
    let root = fixture.snapshot.committee_members_root();
    {
        let store = build_store(&path, &fixture, true);
        let mut tampered = fixture.members.as_slice().to_vec();
        tampered[2].weight += 1;
        store
            .db
            .put_cf(
                &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                root.as_bytes(),
                CommitteeMembers::new(tampered).unwrap().encode(),
            )
            .unwrap();

        assert!(matches!(
            store.committee_members(fixture.profile.into(), root),
            Err(CommitteeMembersStoreError::RootMismatch)
        ));
        assert!(matches!(
            store.resolve_committee_members(
                fixture.genesis,
                fixture.profile.into(),
                &fixture.snapshot
            ),
            Err(CommitteeMembersStoreError::RootMismatch)
        ));
    }
    remove_test_directory(path);
}

#[test]
fn a_node_without_the_source_state_fails_closed() {
    let fixture = fixture();
    let path = test_directory("retention-no-source");
    {
        let store = TraiDagStore::open_with_genesis(&path, fixture.genesis).unwrap();
        assert!(
            store
                .resolve_committee_members(
                    fixture.genesis,
                    fixture.profile.into(),
                    &fixture.snapshot
                )
                .is_err(),
            "reconstruction must not invent a committee without its source state"
        );
    }
    remove_test_directory(path);
}

#[test]
fn committee_reconstruction_reads_only_columns_pruning_must_not_touch() {
    const REQUIRED: [&str; 5] = [
        schema::CF_STATE_NODE,
        schema::CF_CUT,
        schema::CF_CUT_HEIGHT,
        schema::CF_CUT_STATE,
        schema::CF_VERIFIED_FINALITY,
    ];
    const PRUNABLE: [&str; 2] = [schema::CF_WORK_BODY, schema::CF_RETENTION];

    for column in REQUIRED {
        assert!(
            !PRUNABLE.contains(&column),
            "{column} must never become prunable"
        );
    }

    let fixture = fixture();
    for column in REQUIRED {
        let path = test_directory("retention-required-column");
        {
            let store = build_store(&path, &fixture, false);
            store
                .resolve_committee_members(
                    fixture.genesis,
                    fixture.profile.into(),
                    &fixture.snapshot,
                )
                .expect("the intact store must rebuild the committee");

            let handle = store.cf(column).unwrap();
            let keys: Vec<Box<[u8]>> = store
                .db
                .iterator_cf(&handle, rocksdb::IteratorMode::Start)
                .map(|entry| entry.unwrap().0)
                .collect();
            assert!(
                !keys.is_empty(),
                "{column} was expected to hold fixture data"
            );

            let mut batch = WriteBatch::default();
            batch.delete_cf(
                &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
                fixture.snapshot.committee_members_root().as_bytes(),
            );
            for key in &keys {
                batch.delete_cf(&handle, key);
            }
            store.write_sync(batch).unwrap();
            store.nodes().clear();

            assert!(
                store
                    .resolve_committee_members(
                        fixture.genesis,
                        fixture.profile.into(),
                        &fixture.snapshot
                    )
                    .is_err(),
                "dropping {column} must break reconstruction"
            );
        }
        remove_test_directory(path);
    }
}
