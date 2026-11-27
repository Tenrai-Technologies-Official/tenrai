use super::*;
use crate::pos::PendingExitQueue;
use crate::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CommitteeLimits, ConsensusProfile,
    EmissionPolicy, ExecutionIdentity, ExecutionLimits, ExecutionRules, FeeRules, LedgerRules,
    MaximumSingleBlock, OperatingWorkProfile, QueueLimits, RegistrationBatchLimits, Target,
    TenQProfile, TransactionLimits, TransactionMassRules, ValueRoot, WORK_HEADER_VERSION,
    WorkBodyLimits, WorkMassRules,
};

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
    let work = OperatingWorkProfile::release();
    let target = |value| {
        let mut bytes = [0_u8; 32];
        bytes[31] = value;
        Target::from_be_bytes(bytes).unwrap()
    };

    let per_cut = u64::from(work.registration_block_cap());
    let admission = AdmissionCapacityProfile::new(
        Hash384([3; 48]),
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
    ConsensusProfile::new(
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
        Hash384([4; 48]),
    )
    .unwrap()
}

fn genesis() -> GenesisDescriptor {
    GenesisDescriptor::new(
        profile(),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
    )
    .unwrap()
}

fn state(params_hash: Hash384) -> StateCommitment {
    StateCommitment::new(
        WORK_HEADER_VERSION,
        42,
        ValueRoot::new(Hash384([1; 48]), 64),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([12; 48]),
        Hash384([5; 48]),
        PendingExitQueue::empty().root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([12; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        params_hash,
    )
}

fn segments(state: StateCommitment) -> Vec<SegmentDescriptor> {
    SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            SegmentDescriptor::new(
                namespace,
                0,
                namespace.state_root(state),
                Hash384([namespace.as_byte() + 1; 48]),
                1,
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn manifest_round_trips_with_its_exact_state_commitment() {
    let genesis = genesis();
    let state = state(genesis.params_hash());
    let manifest =
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, segments(state)).unwrap();
    let encoded = manifest.encode();

    assert_eq!(
        encoded.len(),
        STATE_SNAPSHOT_MANIFEST_HEADER_BYTES + SEGMENT_DESCRIPTOR_BYTES * SNAPSHOT_NAMESPACE_COUNT
    );
    assert_eq!(manifest.anchor_height(), 42);
    assert_eq!(
        StateSnapshotManifest::decode(&encoded, genesis),
        Ok(manifest.clone())
    );

    let changed =
        StateSnapshotManifest::new(genesis, Hash384([13; 48]), state, segments(state)).unwrap();
    assert_ne!(manifest.commitment(), changed.commitment());
}

#[test]
fn manifest_capacity_uses_the_full_encoded_counter_range() {
    assert_eq!(MAX_SNAPSHOT_SEGMENTS, 1 << 20);
    const { assert!(MAX_STATE_SNAPSHOT_MANIFEST_BYTES <= 128 * 1024 * 1024) };
}

#[test]
fn key_registry_has_a_canonical_snapshot_namespace() {
    assert_eq!(SnapshotNamespace::KeyRegistry.as_byte(), 4);
    assert_eq!(
        SnapshotNamespace::from_byte(4),
        Ok(SnapshotNamespace::KeyRegistry)
    );
    assert_eq!(SnapshotNamespace::StakeState.as_byte(), 5);
    assert_eq!(
        SnapshotNamespace::ALL,
        [
            SnapshotNamespace::Utxo,
            SnapshotNamespace::RegistrationQueue,
            SnapshotNamespace::BlockStatus,
            SnapshotNamespace::ValidatorRegistry,
            SnapshotNamespace::KeyRegistry,
            SnapshotNamespace::StakeState,
            SnapshotNamespace::ProposerPriority,
            SnapshotNamespace::EpochState,
            SnapshotNamespace::Emission,
            SnapshotNamespace::Daa,
            SnapshotNamespace::Settlement,
            SnapshotNamespace::Compute,
            SnapshotNamespace::PendingExit,
            SnapshotNamespace::EmissionAccounting,
            SnapshotNamespace::StateNodes,
            SnapshotNamespace::AvailabilityQueue,
            SnapshotNamespace::Attendance,
            SnapshotNamespace::PrivateNullifiers,
            SnapshotNamespace::PrivateRecipients,
            SnapshotNamespace::PrivateRecordLog,
            SnapshotNamespace::AnchorChanges,
            SnapshotNamespace::PrivateNoteLog,
            SnapshotNamespace::PrivateSpendLog,
        ]
    );
    assert_eq!(SnapshotNamespace::StateNodes.as_byte(), 14);
    assert_eq!(
        SnapshotNamespace::from_byte(14),
        Ok(SnapshotNamespace::StateNodes)
    );
    assert_eq!(SnapshotNamespace::AvailabilityQueue.as_byte(), 15);
    assert_eq!(
        SnapshotNamespace::from_byte(15),
        Ok(SnapshotNamespace::AvailabilityQueue)
    );
    assert_eq!(SnapshotNamespace::Attendance.as_byte(), 16);
    assert_eq!(
        SnapshotNamespace::from_byte(16),
        Ok(SnapshotNamespace::Attendance)
    );

    let state = state(genesis().params_hash());
    assert_eq!(
        SnapshotNamespace::KeyRegistry.state_root(state),
        state.key_registry_root()
    );
    assert_eq!(
        SnapshotNamespace::PendingExit.state_root(state),
        state.pending_exit_root()
    );
    assert_eq!(
        SnapshotNamespace::EmissionAccounting.state_root(state),
        state.emission_accounting_root()
    );
    assert_eq!(
        SnapshotNamespace::StateNodes.state_root(state),
        state_nodes_namespace_root(state)
    );
    assert_eq!(
        SnapshotNamespace::AvailabilityQueue.state_root(state),
        state.availability_queue_root()
    );
    assert_eq!(
        SnapshotNamespace::Attendance.state_root(state),
        state.attendance_root()
    );
    let descriptor = SegmentDescriptor::new(
        SnapshotNamespace::KeyRegistry,
        0,
        state.key_registry_root(),
        Hash384([13; 48]),
        1,
    )
    .unwrap();
    assert_eq!(descriptor.encode()[0], 4);
    assert_eq!(
        SegmentDescriptor::from_bytes(&descriptor.encode()),
        Ok(descriptor)
    );
}

#[test]
fn decoder_rejects_state_or_namespace_mutation() {
    let genesis = genesis();
    let state = state(genesis.params_hash());
    let manifest =
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, segments(state)).unwrap();

    let mut wrong_root = manifest.encode();
    wrong_root[197] ^= 1;
    assert_eq!(
        StateSnapshotManifest::decode(&wrong_root, genesis),
        Err(StateSnapshotManifestError::StateRootMismatch)
    );

    let mut unknown_namespace = manifest.encode();
    unknown_namespace[STATE_SNAPSHOT_MANIFEST_HEADER_BYTES] = 255;
    assert_eq!(
        StateSnapshotManifest::decode(&unknown_namespace, genesis),
        Err(StateSnapshotManifestError::Segment(
            SegmentDescriptorError::UnknownNamespace(255)
        ))
    );
}

#[test]
fn manifest_requires_a_complete_canonical_segment_map() {
    let genesis = genesis();
    let state = state(genesis.params_hash());
    let mut unordered = segments(state);
    unordered.swap(0, 1);
    assert_eq!(
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, unordered),
        Err(StateSnapshotManifestError::NonCanonicalDescriptorOrder)
    );

    let mut duplicate = segments(state);
    duplicate.insert(1, duplicate[0]);
    assert_eq!(
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, duplicate),
        Err(StateSnapshotManifestError::NonCanonicalDescriptorOrder)
    );

    let mut incomplete = segments(state);
    incomplete.pop();
    assert_eq!(
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, incomplete),
        Err(StateSnapshotManifestError::MissingNamespace(
            SnapshotNamespace::PrivateSpendLog
        ))
    );

    let mut incomplete = segments(state);
    incomplete.remove(usize::from(SnapshotNamespace::KeyRegistry.as_byte()));
    assert_eq!(
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, incomplete),
        Err(StateSnapshotManifestError::MissingNamespace(
            SnapshotNamespace::KeyRegistry
        ))
    );

    let mut incomplete = segments(state);
    incomplete.remove(usize::from(SnapshotNamespace::PendingExit.as_byte()));
    assert_eq!(
        StateSnapshotManifest::new(genesis, Hash384([12; 48]), state, incomplete),
        Err(StateSnapshotManifestError::MissingNamespace(
            SnapshotNamespace::PendingExit
        ))
    );
}
