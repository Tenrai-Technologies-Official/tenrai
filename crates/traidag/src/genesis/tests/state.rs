use super::*;
use crate::{
    ActiveCommittee, ActiveValidator, AdmissionCapacityProfile, AdmissionQueueLimits,
    AttendanceState, BlockStatus, CommitteeLimits, EPOCH_SNAPSHOT_RECORD_VERSION, EmissionPolicy,
    Encoder, ExecutionIdentity, ExecutionLimits, ExecutionRules, FeeRules, LedgerRules,
    MaximumSingleBlock, Network, OperatingWorkProfile, QueueLimits, RegistrationBatchLimits,
    Target, TenQProfile, TransactionLimits, TransactionMassRules, ValueRoot, WORK_HEADER_VERSION,
    WorkBodyLimits, WorkMassRules, disabled_compute_root,
};
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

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
    let operating = OperatingWorkProfile::release();
    let mut initial_target = [0_u8; 32];
    initial_target[31] = 1;
    let mut maximum_target = [0_u8; 32];
    maximum_target[31] = 2;
    let daa = operating
        .daa_parameters(
            Target::from_be_bytes(initial_target).unwrap(),
            Target::from_be_bytes(maximum_target).unwrap(),
        )
        .unwrap();
    let batch = crate::consensus_profile::canonical::batch_limits(operating);

    let per_cut = operating.registration_block_cap();
    let admission = AdmissionCapacityProfile::new(
        Hash384([3; 48]),
        RegistrationBatchLimits {
            blocks: operating.registration_block_cap(),
            encoded_bytes: u64::from(per_cut) * 40_000,
            logical_mass: u64::from(per_cut) * 80_000,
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
        operating,
        daa,
        admission,
        QueueLimits {
            max_entries: admission.queue_limits().blocks,
            max_encoded_bytes: admission.queue_limits().encoded_bytes,
        },
        ExecutionLimits {
            max_blocks: operating.execution_block_cap(),
            max_encoded_bytes: batch.0,
            max_logical_mass: batch.1,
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

fn snapshot(
    profile: ConsensusProfile,
    validators: Hash384,
    positions: Hash384,
) -> (EpochSnapshot, crate::CommitteeMembers) {
    let active = ActiveValidator {
        validator_id: Hash384([9; 48]),
        consensus_public_key: [7; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: crate::test_support::validator_endpoint(9),
        weight: 100,
    };
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        100,
        vec![active.clone()],
        profile.committee_limits(),
    )
    .unwrap();
    let descriptor = committee.descriptor().unwrap();
    let mut encoder = Encoder::default();
    encoder.u16(EPOCH_SNAPSHOT_RECORD_VERSION);
    encoder.u8(0);
    encoder.u64(0);
    encoder.u64(0);
    encoder.hash384(validators);
    encoder.hash384(positions);
    encoder.hash384(AttendanceState::empty().root());
    encoder.hash384(descriptor.validator_set_id());
    encoder.u128(descriptor.total_eligible_weight());
    encoder.u128(descriptor.active_weight());
    encoder.u128(descriptor.quorum_weight());
    encoder.u32(descriptor.member_count());
    encoder.hash384(descriptor.members_root());
    (
        EpochSnapshot::decode_record(profile.into(), &encoder.finish()).unwrap(),
        committee.members().unwrap(),
    )
}

fn epoch_update(profile: ConsensusProfile, snapshot: &EpochSnapshot) -> EpochStateUpdate {
    bootstrap_epoch_state(profile, snapshot).unwrap()
}

#[derive(Clone, Copy)]
struct GenesisStateRoots {
    validators: Hash384,
    key_registry_root: Hash384,
    positions: Hash384,
    proposer_priority_root: Hash384,
    epoch_root: Hash384,
    daa_root: Hash384,
    queue_root: Hash384,
}

impl GenesisStateRoots {
    fn from_state(state: StateCommitment) -> Self {
        Self {
            validators: state.validator_registry_root(),
            key_registry_root: state.key_registry_root(),
            positions: state.stake_state_root(),
            proposer_priority_root: state.proposer_priority_root(),
            epoch_root: state.epoch_state_root(),
            daa_root: state.daa_root(),
            queue_root: state.queue_root(),
        }
    }
}

fn state(profile: ConsensusProfile, roots: GenesisStateRoots) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        ValueRoot::new(Hash384([5; 48]), 20_000_000),
        roots.queue_root,
        crate::AvailabilityQueue::empty_root(),
        BlockStatus::empty().root(),
        roots.validators,
        roots.key_registry_root,
        roots.positions,
        PendingExitQueue::empty().root(),
        roots.proposer_priority_root,
        roots.epoch_root,
        EmissionState::new(profile.emission()).unwrap().commitment(),
        canonical_genesis_emission_accounting(profile)
            .unwrap()
            .commitment(),
        roots.daa_root,
        canonical_genesis_settlement_root(profile).unwrap(),
        disabled_compute_root(),
        profile.params_hash(),
    )
}

fn with_compute_root(state: StateCommitment, compute_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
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

fn with_block_status_root(state: StateCommitment, block_status_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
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

fn with_settlement_root(state: StateCommitment, settlement_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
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

fn with_proposer_priority_root(
    state: StateCommitment,
    proposer_priority_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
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

fn with_emission_accounting_root(
    state: StateCommitment,
    emission_accounting_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        emission_accounting_root,
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

fn artifacts() -> (
    ConsensusProfile,
    GenesisDescriptor,
    StateCommitment,
    DaaControllerStateRecord,
    EpochSnapshot,
    crate::CommitteeMembers,
) {
    let profile = profile();
    let validators = Hash384([16; 48]);
    let positions = Hash384([17; 48]);
    let (snapshot, members) = snapshot(profile, validators, positions);
    let daa_state = DaaControllerStateRecord::from_state(
        DaaControllerState::new(
            profile.daa(),
            profile.admission(),
            profile.controller_segment_id(),
            0,
        )
        .unwrap(),
    );
    let committee = snapshot
        .resolve_committee(profile.into(), &members)
        .unwrap();
    let proposer_priority = canonical_genesis_proposer_priority_state(&committee).unwrap();
    let state = state(
        profile,
        GenesisStateRoots {
            validators,
            key_registry_root: KeyRegistry::empty().root(),
            positions,
            proposer_priority_root: proposer_priority.root(),
            epoch_root: epoch_update(profile, &snapshot).root(),
            daa_root: daa_state.commitment(),
            queue_root: Hash384([6; 48]),
        },
    );
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([18; 48]),
        state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    (profile, descriptor, state, daa_state, snapshot, members)
}

#[test]
fn bundle_rebuilds_the_canonical_epoch_zero_artifacts() {
    let (profile, descriptor, genesis_state, daa_state, snapshot, members) = artifacts();
    let bundle = GenesisStateBundle::new(
        profile,
        descriptor.genesis_id(),
        descriptor,
        genesis_state,
        daa_state,
        snapshot.clone(),
        members.clone(),
    )
    .unwrap();

    assert_eq!(bundle.genesis_id(), descriptor.genesis_id());
    assert_eq!(bundle.state(), genesis_state);
    assert_eq!(
        bundle.resolved_state(profile).unwrap().state(),
        genesis_state
    );
    assert_eq!(bundle.daa_state(), daa_state);
    assert_eq!(
        bundle.emission_state().commitment(),
        genesis_state.emission_root()
    );
    assert_eq!(
        bundle.emission_accounting().commitment(),
        genesis_state.emission_accounting_root()
    );
    let accounting = bundle
        .emission_accounting()
        .accounting(profile.emission(), profile.execution_rules().chain_id())
        .unwrap();
    assert_eq!(
        accounting.minted_atoms(),
        profile.emission().developer_allocation_atoms()
    );
    assert_eq!(bundle.epoch_snapshot(), &snapshot);
    assert_eq!(
        bundle.proposer_priority_state().root(),
        genesis_state.proposer_priority_root()
    );
    assert_eq!(
        bundle.epoch_state_update().root(),
        genesis_state.epoch_state_root()
    );
    assert!(bundle.epoch_state_nodes().count() > 0);
}

#[test]
fn generated_genesis_binds_the_profile_empty_settlement_state() {
    let (profile, descriptor, genesis_state, daa_state, snapshot, members) = artifacts();
    let expected_root = canonical_genesis_settlement_root(profile).unwrap();
    assert_eq!(genesis_state.settlement_root(), expected_root);

    let bundle = GenesisStateBundle::new(
        profile,
        descriptor.genesis_id(),
        descriptor,
        genesis_state,
        daa_state,
        snapshot,
        members.clone(),
    )
    .unwrap();
    assert_eq!(bundle.state().settlement_root(), expected_root);
}

#[test]
fn generated_genesis_binds_the_zeroed_committee_priority_state() {
    let (profile, descriptor, genesis_state, daa_state, snapshot, members) = artifacts();
    let committee = snapshot
        .resolve_committee(profile.into(), &members)
        .unwrap();
    let expected = canonical_genesis_proposer_priority_state(&committee).unwrap();
    assert_eq!(genesis_state.proposer_priority_root(), expected.root());

    let bundle = GenesisStateBundle::new(
        profile,
        descriptor.genesis_id(),
        descriptor,
        genesis_state,
        daa_state,
        snapshot,
        members.clone(),
    )
    .unwrap();
    assert_eq!(bundle.proposer_priority_state(), &expected);
}

#[test]
fn bundle_rejects_an_unexpected_genesis_identity() {
    let (profile, descriptor, state, daa_state, snapshot, members) = artifacts();
    assert_eq!(
        GenesisStateBundle::new(
            profile,
            Hash384([99; 48]),
            descriptor,
            state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::GenesisIdentity)
    );
}

#[test]
fn bundle_rejects_a_head_that_does_not_commit_the_state() {
    let (profile, descriptor, genesis_state, daa_state, snapshot, members) = artifacts();
    let mut roots = GenesisStateRoots::from_state(genesis_state);
    roots.queue_root = Hash384([77; 48]);
    let wrong_state = state(profile, roots);
    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            wrong_state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::StateRoot)
    );
}

#[test]
fn bundle_rejects_a_nonempty_key_registry_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let mut roots = GenesisStateRoots::from_state(genesis_state);
    roots.key_registry_root = Hash384([78; 48]);
    let nonempty_registry = state(profile, roots);
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([19; 48]),
        nonempty_registry.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            nonempty_registry,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::KeyRegistryRoot)
    );
}

#[test]
fn bundle_rejects_a_noncanonical_block_status_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let altered_state = with_block_status_root(genesis_state, Hash384([79; 48]));
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([20; 48]),
        altered_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            altered_state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::BlockStatusRoot)
    );
}

#[test]
fn bundle_rejects_a_noncanonical_settlement_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let altered_state = with_settlement_root(genesis_state, Hash384([79; 48]));
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([21; 48]),
        altered_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            altered_state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::SettlementRoot)
    );
}

#[test]
fn bundle_rejects_a_noncanonical_proposer_priority_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let altered_state = with_proposer_priority_root(genesis_state, Hash384([79; 48]));
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([22; 48]),
        altered_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            altered_state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::ProposerPriorityRoot)
    );
}

#[test]
fn bundle_rejects_a_noncanonical_disabled_compute_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();

    for compute_root in [Hash384::ZERO, Hash384([79; 48])] {
        let altered_state = with_compute_root(genesis_state, compute_root);
        let descriptor = GenesisDescriptor::new(
            profile,
            Hash384([20; 48]),
            altered_state.root(),
            snapshot.committee().validator_set_id(),
        )
        .unwrap();

        assert_eq!(
            GenesisStateBundle::new(
                profile,
                descriptor.genesis_id(),
                descriptor,
                altered_state,
                daa_state,
                snapshot.clone(),
                members.clone(),
            ),
            Err(GenesisStateBundleError::ComputeRoot)
        );
    }
}

#[test]
fn bundle_rejects_a_noncanonical_emission_accounting_root() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let altered_state = with_emission_accounting_root(genesis_state, Hash384([79; 48]));
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([23; 48]),
        altered_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();

    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            altered_state,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::EmissionAccountingRoot)
    );
}

#[test]
fn bundle_rejects_uncommitted_daa_and_epoch_state() {
    let (profile, _, genesis_state, daa_state, snapshot, members) = artifacts();
    let mut roots = GenesisStateRoots::from_state(genesis_state);
    roots.daa_root = Hash384([78; 48]);
    let daa_mismatch = state(profile, roots);
    let daa_descriptor = GenesisDescriptor::new(
        profile,
        Hash384([19; 48]),
        daa_mismatch.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    assert_eq!(
        GenesisStateBundle::new(
            profile,
            daa_descriptor.genesis_id(),
            daa_descriptor,
            daa_mismatch,
            daa_state,
            snapshot.clone(),
            members.clone(),
        ),
        Err(GenesisStateBundleError::DaaRoot)
    );

    let mut roots = GenesisStateRoots::from_state(genesis_state);
    roots.epoch_root = Hash384([79; 48]);
    let epoch_mismatch = state(profile, roots);
    let epoch_descriptor = GenesisDescriptor::new(
        profile,
        Hash384([20; 48]),
        epoch_mismatch.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    assert_eq!(
        GenesisStateBundle::new(
            profile,
            epoch_descriptor.genesis_id(),
            epoch_descriptor,
            epoch_mismatch,
            daa_state,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::EpochStateRoot)
    );
}

#[test]
fn bundle_rejects_a_non_initial_daa_controller_record() {
    let (profile, _, genesis_state, _, snapshot, members) = artifacts();
    let altered_daa = DaaControllerStateRecord::from_state(
        DaaControllerState::new(profile.daa(), profile.admission(), Hash384([80; 48]), 0).unwrap(),
    );
    let mut roots = GenesisStateRoots::from_state(genesis_state);
    roots.daa_root = altered_daa.commitment();
    let altered_state = state(profile, roots);
    let descriptor = GenesisDescriptor::new(
        profile,
        Hash384([21; 48]),
        altered_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    assert_eq!(
        GenesisStateBundle::new(
            profile,
            descriptor.genesis_id(),
            descriptor,
            altered_state,
            altered_daa,
            snapshot,
            members.clone(),
        ),
        Err(GenesisStateBundleError::DaaInitialState)
    );
}
