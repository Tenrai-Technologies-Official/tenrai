use super::{
    CommitteeMembersStoreError, EpochSnapshotStoreError, RocksEpochSnapshotResolver,
    RocksEvidenceCommitteeResolver, TraiDagStore, install::FINALIZED_HEAD_KEY, schema,
};
use crate::certified_record::test_availability_receipt;
use crate::rocks::test_support::{remove_test_directory, test_directory, validator_endpoint};
use crate::{
    EpochSnapshotAnchor, EpochSnapshotAnchorOrigin, FinalizedEpochSnapshotSource,
    RawCertifiedCutRecord,
};
use rocksdb::WriteBatch;
use std::path::PathBuf;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_traidag::consensus_profile::canonical::NetworkIdentity;
use tenrai_traidag::pos::{
    CutTransitionProof, PendingExitQueue, initial_validator_position_index_update,
};
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, Certificate, CertificateSignature, CommitteeLimits,
    CommitteeMembers, ConsensusProfile, CutCandidate, CutCommitment, DaaControllerState,
    DaaControllerStateRecord, EmissionAccounting, EmissionState, EpochSnapshot,
    EpochSnapshotOrigin, EpochSnapshotRequest, EpochState, EpochStateUpdate,
    EvidenceCommitteeResolver, EvidenceCommitteeResolverError, FinalizedDaaCut, FinalizedHead,
    GenesisDescriptor, KeyRegistry, Network, ParentPrecommitReceipt, PosState, PostCutQueueUsage,
    ProposerPriorityState, RegistrationBatchUsage, ResolvedFinalizedState, SettlementLimits,
    SettlementState, StakePositionKind, StakePositionLifecycle, StakePositionRecord,
    StateCommitment, Target, ValidatorLifecycle, ValidatorRecord, ValueRoot, VoteBody, VotePhase,
    disabled_compute_root, ordered_index::OrderedIndexMemoryNodeStore, patricia::MemoryNodeStore,
};

#[path = "epoch_snapshot_provenance.rs"]
mod provenance;
pub(in crate::rocks) use provenance::*;

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn bench_profile() -> ConsensusProfile {
    profile()
}

pub(crate) fn profile() -> ConsensusProfile {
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

fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

fn empty_registration_queue(profile: ConsensusProfile) -> tenrai_traidag::RegistrationQueue {
    tenrai_traidag::RegistrationQueue::from_bytes(&[], profile.queue_limits())
        .expect("an empty registration queue is valid")
}

fn empty_availability_queue(profile: ConsensusProfile) -> tenrai_traidag::AvailabilityQueue {
    tenrai_traidag::AvailabilityQueue::from_bytes(&[], profile.availability_queue_limits())
        .expect("an empty availability queue is valid")
}

pub(super) fn state(profile: ConsensusProfile, height: u64, marker: u8) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(hash(marker), 9),
        empty_registration_queue(profile).root(),
        empty_availability_queue(profile)
            .root()
            .expect("an empty availability queue has a root"),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        KeyRegistry::empty().root(),
        hash(marker.wrapping_add(4)),
        PendingExitQueue::empty().root(),
        hash(marker.wrapping_add(5)),
        hash(marker.wrapping_add(6)),
        hash(marker.wrapping_add(7)),
        hash(marker.wrapping_add(11)),
        hash(marker.wrapping_add(8)),
        hash(marker.wrapping_add(9)),
        disabled_compute_root(),
        profile.params_hash(),
    )
}

fn with_emission_root(state: StateCommitment, emission_root: Hash384) -> StateCommitment {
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
        emission_root,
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
        tenrai_traidag::AvailabilityQueue::empty_root(),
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

fn with_daa_root(state: StateCommitment, daa_root: Hash384) -> StateCommitment {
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
        daa_root,
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

fn daa_records(
    profile: ConsensusProfile,
    source_height: u64,
) -> (DaaControllerStateRecord, DaaControllerStateRecord) {
    let origin = source_height.checked_sub(1).unwrap();
    let state = DaaControllerState::new(
        profile.daa(),
        profile.admission(),
        profile.controller_segment_id(),
        origin,
    )
    .unwrap();
    let usage = RegistrationBatchUsage {
        blocks: 0,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    };
    let queue = PostCutQueueUsage {
        blocks: 0,
        encoded_bytes: 0,
    };
    let cut = |height| {
        FinalizedDaaCut::new(
            height,
            profile.controller_segment_id(),
            profile.admission().profile_id(),
            usage,
            queue,
            &[],
        )
    };
    let (state, _) = state.apply_finalized_cut(cut(source_height)).unwrap();
    let source = DaaControllerStateRecord::from_state(state);
    let (state, _) = state
        .apply_finalized_cut(cut(source_height.checked_add(1).unwrap()))
        .unwrap();
    (source, DaaControllerStateRecord::from_state(state))
}

fn with_epoch_state_root(state: StateCommitment, epoch_state_root: Hash384) -> StateCommitment {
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
        epoch_state_root,
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
}

fn with_pos_state_roots(state: StateCommitment, stake: &PosState) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        state.block_status_root(),
        stake.validator_registry_root(),
        state.key_registry_root(),
        stake.stake_state_root(),
        stake.pending_exit_root(),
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

fn with_proposer_priority_root(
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

fn with_settlement_root(state: StateCommitment, settlement_root: Hash384) -> StateCommitment {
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

pub(super) fn record_with_state(
    genesis: GenesisDescriptor,
    state: StateCommitment,
    marker: u8,
    previous_cut_id: Hash384,
) -> RawCertifiedCutRecord {
    record_with_state_and_parent_precommit_receipt(
        genesis,
        state,
        marker,
        previous_cut_id,
        ParentPrecommitReceipt::not_sampled(),
    )
}

pub(super) fn record_with_state_and_parent_precommit_receipt(
    genesis: GenesisDescriptor,
    state: StateCommitment,
    marker: u8,
    previous_cut_id: Hash384,
    parent_precommit_receipt: ParentPrecommitReceipt,
) -> RawCertifiedCutRecord {
    let validator_set_id = hash(marker.wrapping_add(14));
    let availability_receipt = test_availability_receipt(
        genesis.chain_id(),
        genesis.protocol_version(),
        genesis.params_hash(),
        state.height().checked_sub(1).unwrap(),
        previous_cut_id,
        validator_set_id,
        state.height(),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            genesis.chain_id(),
            genesis.protocol_version(),
            state.height(),
            state.height(),
            previous_cut_id,
            hash(marker.wrapping_add(12)),
            hash(marker.wrapping_add(13)),
            state.root(),
            validator_set_id,
            genesis.params_hash(),
            hash(marker.wrapping_add(15)),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            parent_precommit_receipt.id(),
        ),
        state,
    )
    .unwrap();
    let certificate = Certificate::new(
        VoteBody::new(
            genesis.chain_id(),
            genesis.protocol_version(),
            validator_set_id,
            state.height(),
            0,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [marker.wrapping_add(16); 3_309],
        }],
    )
    .unwrap();
    RawCertifiedCutRecord::new(
        candidate,
        certificate,
        availability_receipt,
        CutTransitionProof::ordinary(),
        parent_precommit_receipt,
    )
    .unwrap()
}

fn stake_lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn rebuildable_stake_state(profile: ConsensusProfile) -> (PosState, Vec<(Hash384, Vec<u8>)>) {
    let state = PosState::empty();
    let nodes = MemoryNodeStore::default();
    let exits = OrderedIndexMemoryNodeStore::default();
    let validator_id = hash(61);
    let position_id = hash(62);
    let position_index = initial_validator_position_index_update(
        &nodes,
        validator_id,
        position_id,
        profile
            .epoch_snapshot_limits()
            .max_positions_per_validator(),
    )
    .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator_id,
        stake_lock(63),
        0,
        0,
        [64; MLDSA65_PUBLIC_KEY_BYTES],
        validator_endpoint(64),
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
        stake_lock(65),
        validator_id,
        validator.penalty_generation(),
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let mut overlay = state.overlay(&nodes, &nodes, &exits);
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply(&update).unwrap();
    let nodes = position_index
        .nodes()
        .chain(update.validator_nodes())
        .chain(update.stake_nodes())
        .chain(update.pending_exit_nodes())
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    (state, nodes)
}

struct FixtureNodeReader<'a> {
    nodes: &'a [(Hash384, Vec<u8>)],
}

impl tenrai_traidag::patricia::NodeReader for FixtureNodeReader<'_> {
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

fn frozen_epoch_state(
    profile: ConsensusProfile,
    source: &RawCertifiedCutRecord,
    stake: &PosState,
    nodes: &[(Hash384, Vec<u8>)],
) -> (tenrai_traidag::EpochStateUpdate, CommitteeMembers) {
    let resolved = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::from_candidate(source.candidate()),
        source.candidate().state(),
    )
    .unwrap();
    let reader = FixtureNodeReader { nodes };
    let (snapshot, members) = EpochSnapshot::derive_for_epoch(
        profile.into(),
        resolved,
        stake,
        &reader,
        &reader,
        &reader,
        1,
    )
    .unwrap();
    let epoch_state = EpochState::empty();
    let nodes = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(profile.into(), &nodes);
    overlay.insert(snapshot).unwrap();
    (overlay.finish().unwrap(), members)
}
