use super::*;
use crate::StoreIdentity;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CommitteeLimits, ConsensusProfile,
    EmissionPolicy, ExecutionIdentity, ExecutionLimits, ExecutionRules, FeeRules, LedgerRules,
    MaximumSingleBlock, Network, OperatingWorkProfile, QueueLimits, RegistrationBatchLimits,
    Target, TenQProfile, TransactionLimits, TransactionMassRules, WORK_HEADER_VERSION,
    WorkBodyLimits, WorkMassRules,
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn descriptor() -> GenesisDescriptor {
    GenesisDescriptor::new(
        profile(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap()
}

fn profile() -> ConsensusProfile {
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
            Hash384([1; 48]),
            WORK_HEADER_VERSION,
            TenQProfile::Test,
            Hash384([2; 48]),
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
    let operating_work = OperatingWorkProfile::release();

    let per_cut = u64::from(operating_work.registration_block_cap());
    let mut initial_target = [0_u8; 32];
    initial_target[31] = 1;
    let mut maximum_target = [0_u8; 32];
    maximum_target[31] = 2;
    let daa = operating_work
        .daa_parameters(
            Target::from_be_bytes(initial_target).unwrap(),
            Target::from_be_bytes(maximum_target).unwrap(),
        )
        .unwrap();
    let admission = AdmissionCapacityProfile::new(
        Hash384([6; 48]),
        RegistrationBatchLimits {
            blocks: operating_work.registration_block_cap(),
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
    ConsensusProfile::new(
        rules,
        operating_work,
        daa,
        admission,
        QueueLimits {
            max_entries: admission.queue_limits().blocks,
            max_encoded_bytes: admission.queue_limits().encoded_bytes,
        },
        ExecutionLimits {
            max_blocks: operating_work.execution_block_cap(),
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
        Hash384([7; 48]),
    )
    .unwrap()
}

fn test_directory() -> PathBuf {
    let nonce = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-traidag-genesis-bootstrap-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn descriptor_bootstrap_matches_store_identity_and_is_one_time_only() {
    let descriptor = descriptor();
    let identity = StoreIdentity::from_genesis(descriptor).unwrap();
    let path = test_directory();
    let store = TraiDagStore::open(&path, identity).unwrap();

    store.initialize_genesis(descriptor).unwrap();
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), GENESIS_HEAD_KEY)
            .unwrap(),
        Some(descriptor.head_record().to_vec())
    );
    assert_eq!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), FINALIZED_HEAD_KEY)
            .unwrap(),
        Some(descriptor.head_record().to_vec())
    );
    assert!(matches!(
        store.initialize_genesis(descriptor),
        Err(GenesisBootstrapError::AlreadyInitialized)
    ));
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn descriptor_cannot_bootstrap_a_store_for_another_genesis() {
    let descriptor = descriptor();
    let identity = StoreIdentity::new(
        descriptor.chain_id(),
        Hash384([9; 48]),
        descriptor.params_hash(),
    )
    .unwrap();
    let path = test_directory();
    let store = TraiDagStore::open(&path, identity).unwrap();

    assert!(matches!(
        store.initialize_genesis(descriptor),
        Err(GenesisBootstrapError::IdentityMismatch)
    ));
    assert!(
        store
            .db
            .get_cf(&store.cf(schema::CF_META).unwrap(), FINALIZED_HEAD_KEY)
            .unwrap()
            .is_none()
    );
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn descriptor_aware_open_bootstraps_and_reopens_the_same_anchor() {
    let descriptor = descriptor();
    let path = test_directory();
    let store = TraiDagStore::open_with_genesis(&path, descriptor).unwrap();
    let meta = store.cf(schema::CF_META).unwrap();
    assert_eq!(
        store.db.get_cf(&meta, GENESIS_HEAD_KEY).unwrap(),
        Some(descriptor.head_record().to_vec())
    );
    assert_eq!(
        store.db.get_cf(&meta, FINALIZED_HEAD_KEY).unwrap(),
        Some(descriptor.head_record().to_vec())
    );
    drop(meta);
    drop(store);

    let reopened = TraiDagStore::open_with_genesis(&path, descriptor).unwrap();
    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn descriptor_aware_open_rejects_a_changed_genesis_anchor() {
    let descriptor = descriptor();
    let path = test_directory();
    let store = TraiDagStore::open_with_genesis(&path, descriptor).unwrap();
    let meta = store.cf(schema::CF_META).unwrap();
    let mut altered = *descriptor.head_record();
    altered[106] ^= 1;
    store.db.put_cf(&meta, GENESIS_HEAD_KEY, altered).unwrap();
    drop(meta);
    drop(store);

    assert!(matches!(
        TraiDagStore::open_with_genesis(&path, descriptor),
        Err(StoreError::GenesisHeadMismatch)
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn descriptor_aware_open_rejects_an_unanchored_existing_store() {
    let descriptor = descriptor();
    let identity = StoreIdentity::from_genesis(descriptor).unwrap();
    let path = test_directory();
    let store = TraiDagStore::open(&path, identity).unwrap();
    drop(store);

    assert!(matches!(
        TraiDagStore::open_with_genesis(&path, descriptor),
        Err(StoreError::GenesisHeadMissing)
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn descriptor_aware_open_rejects_a_changed_height_zero_finalized_head() {
    let descriptor = descriptor();
    let path = test_directory();
    let store = TraiDagStore::open_with_genesis(&path, descriptor).unwrap();
    let meta = store.cf(schema::CF_META).unwrap();
    let mut altered = *descriptor.head_record();
    altered[106] ^= 1;
    store.db.put_cf(&meta, FINALIZED_HEAD_KEY, altered).unwrap();
    drop(meta);
    drop(store);

    assert!(matches!(
        TraiDagStore::open_with_genesis(&path, descriptor),
        Err(StoreError::FinalizedHeadGenesisMismatch)
    ));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_current_head_keeps_its_chain_and_the_rules_of_its_height() {
    let descriptor = descriptor();
    for offset in [0, 48, 210] {
        let path = test_directory();
        let store = TraiDagStore::open_with_genesis(&path, descriptor).unwrap();
        let meta = store.cf(schema::CF_META).unwrap();
        let mut altered = *descriptor.head_record();
        altered[50..58].copy_from_slice(&1_u64.to_be_bytes());
        altered[offset] ^= 1;
        store.db.put_cf(&meta, FINALIZED_HEAD_KEY, altered).unwrap();
        drop(meta);
        drop(store);

        let opened = TraiDagStore::open_with_genesis(&path, descriptor);
        if offset == 0 {
            assert!(matches!(opened, Err(StoreError::FinalizedHeadChainId)));
        } else {
            // Rules belong to a height, so they are checked where a head is read.
            let store = opened.expect("the head still belongs to this chain");
            assert!(matches!(
                store.try_finalized_head(descriptor, profile().into()),
                Err(crate::FinalizedStateStoreError::CurrentHeadRules)
            ));
        }
        let _ = std::fs::remove_dir_all(path);
    }
}
