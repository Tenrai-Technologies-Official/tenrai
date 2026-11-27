use super::{
    RetentionStoreError, TraiDagStore,
    install::FINALIZED_HEAD_KEY,
    retention::{CHECKPOINT_KEY, SNAPSHOT_MANIFEST_KEY},
    schema,
};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{RetentionCheckpoint, RetentionFloors, SnapshotAnchor, StoreIdentity};
use rocksdb::WriteBatch;
use std::path::PathBuf;
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_traidag::pos::PendingExitQueue;
use tenrai_traidag::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CommitteeLimits, ConsensusProfile,
    DecodedFinalizedHeadRecord, EmissionPolicy, ExecutionIdentity, ExecutionLimits, ExecutionRules,
    FeeRules, FinalizedHead, GenesisDescriptor, KeyRegistry, LedgerRules, MaximumSingleBlock,
    Network, OperatingWorkProfile, QueueLimits, RegistrationBatchLimits, SegmentDescriptor,
    SnapshotNamespace, StateCommitment, StateSnapshotManifest, Target, TenQProfile,
    TransactionLimits, TransactionMassRules, ValueRoot, WORK_HEADER_VERSION, WorkBodyLimits,
    WorkMassRules, disabled_compute_root,
};

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn genesis() -> GenesisDescriptor {
    let ledger = LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    let rules = ExecutionRules::new(
        ExecutionIdentity::new(
            Network::Development,
            hash(1),
            WORK_HEADER_VERSION,
            TenQProfile::Test,
            hash(2),
        ),
        ledger,
        WorkBodyLimits {
            max_body_bytes: 40_000,
            max_transactions: 8,
            max_authorizations: 80,
            max_transparent_payload_bytes: 8_192,
            transaction_limits: ledger.transaction_limits(),
        },
        WorkMassRules {
            base_body_mass: 1,
            parent_mass: 2,
            max_payload_mass: 80_000,
            transaction: ledger.mass_rules(),
        },
    )
    .unwrap();
    let work = OperatingWorkProfile::release();

    let per_cut = u64::from(work.registration_block_cap());
    let target = |value| {
        let mut bytes = [0_u8; 32];
        bytes[31] = value;
        Target::from_be_bytes(bytes).unwrap()
    };
    let admission = AdmissionCapacityProfile::new(
        hash(3),
        RegistrationBatchLimits {
            blocks: work.registration_block_cap(),
            encoded_bytes: per_cut * 40_000,
            logical_mass: per_cut * 80_000,
            authorizations: 32_000,
        },
        AdmissionQueueLimits {
            blocks: 512,
            encoded_bytes: 16_000_000,
        },
        MaximumSingleBlock {
            encoded_bytes: 40_000,
            logical_mass: 80_000,
            authorizations: 80,
        },
    )
    .unwrap();
    let profile = ConsensusProfile::new(
        rules,
        work,
        work.daa_parameters(target(1), target(2)).unwrap(),
        admission,
        QueueLimits {
            max_entries: admission.queue_limits().blocks,
            max_encoded_bytes: admission.queue_limits().encoded_bytes,
        },
        ExecutionLimits {
            max_blocks: work.execution_block_cap(),
            max_encoded_bytes: per_cut * 40_000,
            max_logical_mass: per_cut * 80_000,
            max_authorizations: 32_000,
        },
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
        EmissionPolicy::tenrai_release().unwrap(),
        1,
        hash(4),
    )
    .unwrap();
    GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap()
}

fn state(genesis: GenesisDescriptor) -> StateCommitment {
    state_at(genesis, 1)
}

fn with_compute_root(state: StateCommitment, compute_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        state.availability_queue_root(),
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
    .with_attendance_root(state.attendance_root())
}

pub(super) fn state_at(genesis: GenesisDescriptor, height: u64) -> StateCommitment {
    StateCommitment::new(
        genesis.protocol_version(),
        height,
        ValueRoot::new(hash(8), 9),
        hash(10),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        hash(11),
        hash(12),
        KeyRegistry::empty().root(),
        hash(13),
        PendingExitQueue::empty().root(),
        hash(14),
        hash(15),
        hash(16),
        hash(17),
        hash(20),
        hash(18),
        disabled_compute_root(),
        genesis.params_hash(),
    )
}

pub(super) fn manifest(
    genesis: GenesisDescriptor,
    cut_id: Hash384,
    state: StateCommitment,
) -> StateSnapshotManifest {
    let segments = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            SegmentDescriptor::new(
                namespace,
                0,
                namespace.state_root(state),
                hash(namespace.as_byte().wrapping_add(20)),
                1,
            )
            .unwrap()
        })
        .collect();
    StateSnapshotManifest::new(genesis, cut_id, state, segments).unwrap()
}

pub(super) fn finalized_head(
    genesis: GenesisDescriptor,
    cut_id: Hash384,
    state: StateCommitment,
) -> DecodedFinalizedHeadRecord {
    let mut bytes = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    bytes[..48].copy_from_slice(genesis.chain_id().as_bytes());
    bytes[48..50].copy_from_slice(&genesis.protocol_version().to_be_bytes());
    bytes[50..58].copy_from_slice(&state.height().to_be_bytes());
    bytes[58..66].copy_from_slice(&state.height().to_be_bytes());
    bytes[66..114].copy_from_slice(cut_id.as_bytes());
    bytes[114..162].copy_from_slice(state.root().as_bytes());
    bytes[162..210].copy_from_slice(hash(21).as_bytes());
    bytes[210..258].copy_from_slice(genesis.params_hash().as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

fn prepared_store(
    path: &PathBuf,
) -> (
    TraiDagStore,
    GenesisDescriptor,
    RetentionCheckpoint,
    StateSnapshotManifest,
) {
    let genesis = genesis();
    let store = TraiDagStore::open_with_genesis(path, genesis).unwrap();
    let state = state(genesis);
    let cut_id = hash(22);
    let finalized = finalized_head(genesis, cut_id, state);
    let manifest = manifest(genesis, cut_id, state);
    let checkpoint = RetentionCheckpoint::from_finalized_head(
        StoreIdentity::from_genesis(genesis).unwrap(),
        finalized,
        SnapshotAnchor::new(1, cut_id, state.root(), manifest.commitment()).unwrap(),
        RetentionFloors::new(1, 1, 1, 1),
        1,
    )
    .unwrap();

    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        1_u64.to_be_bytes(),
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
        finalized.encode(),
    );
    store.write_sync(batch).unwrap();
    (store, genesis, checkpoint, manifest)
}

#[test]
fn metadata_pair_is_atomic_and_survives_restart() {
    let path = test_directory("retention-round-trip");
    let (store, genesis, checkpoint, manifest) = prepared_store(&path);
    store
        .persist_retention_metadata(genesis, checkpoint, manifest.clone())
        .unwrap();
    store
        .persist_retention_metadata(genesis, checkpoint, manifest.clone())
        .unwrap();
    let loaded = store.load_retention_metadata(genesis).unwrap().unwrap();
    assert_eq!(loaded.checkpoint(), checkpoint);
    assert_eq!(loaded.manifest(), Some(&manifest));
    drop(store);

    let reopened = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert!(reopened.load_retention_metadata(genesis).unwrap().is_some());
    drop(reopened);
    remove_test_directory(path);
}

#[test]
fn a_retention_snapshot_remains_valid_after_later_finality() {
    let path = test_directory("retention-historical-anchor");
    let (store, genesis, checkpoint, manifest) = prepared_store(&path);
    store
        .persist_retention_metadata(genesis, checkpoint, manifest)
        .unwrap();

    let state = state_at(genesis, 2);
    let cut_id = hash(23);
    let finalized = finalized_head(genesis, cut_id, state);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        2_u64.to_be_bytes(),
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
        finalized.encode(),
    );
    store.write_sync(batch).unwrap();

    assert_eq!(
        store
            .load_retention_metadata(genesis)
            .unwrap()
            .unwrap()
            .checkpoint(),
        checkpoint
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn mismatched_manifest_never_creates_a_partial_pair() {
    let path = test_directory("retention-mismatch");
    let (store, genesis, checkpoint, manifest) = prepared_store(&path);
    let mismatched = RetentionCheckpoint::from_finalized_head(
        StoreIdentity::from_genesis(genesis).unwrap(),
        finalized_head(genesis, checkpoint.snapshot().cut_id(), manifest.state()),
        SnapshotAnchor::new(
            1,
            checkpoint.snapshot().cut_id(),
            manifest.state_root(),
            hash(99),
        )
        .unwrap(),
        checkpoint.floors(),
        1,
    )
    .unwrap();
    assert!(matches!(
        store.persist_retention_metadata(genesis, mismatched, manifest),
        Err(RetentionStoreError::ManifestCommitmentMismatch)
    ));
    let retention = store.cf(schema::CF_RETENTION).unwrap();
    assert!(
        store
            .db
            .get_cf(&retention, CHECKPOINT_KEY)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .db
            .get_cf(&retention, SNAPSHOT_MANIFEST_KEY)
            .unwrap()
            .is_none()
    );
    drop(retention);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn missing_half_or_changed_anchor_fails_closed_on_load() {
    let path = test_directory("retention-tamper");
    let (store, genesis, checkpoint, manifest) = prepared_store(&path);
    let retention = store.cf(schema::CF_RETENTION).unwrap();
    store
        .db
        .put_cf(&retention, CHECKPOINT_KEY, checkpoint.encode())
        .unwrap();
    assert!(matches!(
        store.load_retention_metadata(genesis),
        Err(RetentionStoreError::IncompletePair)
    ));
    store
        .db
        .put_cf(&retention, SNAPSHOT_MANIFEST_KEY, manifest.encode())
        .unwrap();
    store
        .db
        .put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            1_u64.to_be_bytes(),
            hash(98).as_bytes(),
        )
        .unwrap();
    assert!(matches!(
        store.load_retention_metadata(genesis),
        Err(RetentionStoreError::CurrentHeadHeightMismatch)
    ));
    drop(retention);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn nonblocking_retention_floor_yields_to_an_install() {
    let path = test_directory("retention-floor-busy");
    let (store, genesis, _, _) = prepared_store(&path);
    let lock = Arc::clone(&store.install_lock);
    let held = lock.lock().unwrap();

    assert!(matches!(
        store.try_retained_body_history_floor(genesis),
        Err(RetentionStoreError::Busy)
    ));

    drop(held);
    assert!(store.try_retained_body_history_floor(genesis).is_ok());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn history_serving_floor_rejects_a_tampered_current_state() {
    let path = test_directory("retention-history-floor-tampered-state");
    let (store, genesis, checkpoint, _) = prepared_store(&path);
    store
        .record_history_serving_anchor_floor(genesis, checkpoint.finalized_height())
        .unwrap();
    store
        .db
        .delete_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            checkpoint.finalized_cut_id().as_bytes(),
        )
        .unwrap();

    assert!(matches!(
        store.history_serving_anchor_floor(genesis),
        Err(RetentionStoreError::CurrentHeadStateMissing)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn history_serving_floor_rejects_a_non_disabled_compute_root() {
    let path = test_directory("retention-history-floor-compute-root");
    let (store, genesis, checkpoint, _) = prepared_store(&path);
    store
        .record_history_serving_anchor_floor(genesis, checkpoint.finalized_height())
        .unwrap();
    let altered_state = with_compute_root(state(genesis), hash(222));
    let altered_head = finalized_head(genesis, checkpoint.finalized_cut_id(), altered_state);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        altered_head.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        checkpoint.finalized_cut_id().as_bytes(),
        altered_state.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        checkpoint.finalized_cut_id().as_bytes(),
        altered_head.encode(),
    );
    store.write_sync(batch).unwrap();

    assert!(matches!(
        store.history_serving_anchor_floor(genesis),
        Err(RetentionStoreError::CurrentHeadTsp2ComputeRoot)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn history_serving_floor_takes_a_compute_root_only_where_private_rules_run() {
    let path = test_directory("retention-history-floor-private-compute-root");
    let (mut store, genesis, checkpoint, _) = prepared_store(&path);
    store
        .record_history_serving_anchor_floor(genesis, checkpoint.finalized_height())
        .unwrap();
    let altered_state = with_compute_root(state(genesis), hash(222));
    let altered_head = finalized_head(genesis, checkpoint.finalized_cut_id(), altered_state);
    let mut batch = WriteBatch::default();
    batch.put_cf(
        &store.cf(schema::CF_META).unwrap(),
        FINALIZED_HEAD_KEY,
        altered_head.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_STATE).unwrap(),
        checkpoint.finalized_cut_id().as_bytes(),
        altered_state.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        checkpoint.finalized_cut_id().as_bytes(),
        altered_head.encode(),
    );
    store.write_sync(batch).unwrap();

    // Rules that start private transfers after the head do not allow its compute root yet.
    store.private_from = Some(checkpoint.finalized_height() + 1);
    assert!(matches!(
        store.history_serving_anchor_floor(genesis),
        Err(RetentionStoreError::CurrentHeadTsp2ComputeRoot)
    ));
    store.private_from = Some(checkpoint.finalized_height());
    assert_eq!(
        store.history_serving_anchor_floor(genesis).unwrap(),
        checkpoint.finalized_height()
    );

    drop(store);
    remove_test_directory(path);
}
