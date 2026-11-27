use super::*;
use crate::ConsensusProfile;
use crate::pos::{PosMemoryNodeStore, ValidatorPositionIndex, ValidatorPositionIndexUpdate};
use crate::{
    Certificate, CutCandidate, CutCommitment, CutTransitionProof, FinalizedHead, PosState,
    StakePositionKind, StakePositionLifecycle, StakePositionRecord, ValidatorLifecycle,
    ValidatorRecord, ValueRoot, Vote, VoteBody, VotePhase, no_transition_id,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};

struct StaticResolver<'a> {
    snapshot: &'a EpochSnapshot,
    members: &'a crate::CommitteeMembers,
    epoch_state_root: Hash384,
    source: EpochSnapshotSource,
}

impl EpochSnapshotResolver for StaticResolver<'_> {
    fn resolve_epoch_snapshot(
        &self,
        _request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, EpochSnapshotResolutionError> {
        Ok(Some(EpochSnapshotResolution::new(
            self.snapshot.clone(),
            self.members.clone(),
            self.epoch_state_root,
            self.source.clone(),
        )))
    }
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn state(
    profile: ConsensusProfile,
    height: u64,
    pos: &PosState,
    marker: u8,
    epoch_state_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 0),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        pos.validator_registry_root(),
        Hash384([marker.wrapping_add(8); 48]),
        pos.stake_state_root(),
        pos.pending_exit_root(),
        Hash384([marker.wrapping_add(3); 48]),
        epoch_state_root,
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        Hash384([marker.wrapping_add(6); 48]),
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

fn stake_state(key: &MlDsa65KeygenSeed) -> (PosState, PosMemoryNodeStore) {
    let state = PosState::empty();
    let self_bond_id = Hash384([31; 48]);
    let validator_id = Hash384([32; 48]);
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(validator_id)
        .insert(store.position_reader(), self_bond_id, 1)
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator_id,
        lock(33),
        0,
        0,
        key.public_key().to_bytes(),
        crate::test_support::validator_endpoint(32),
        self_bond_id,
        index_update.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let self_bond = StakePositionRecord::new(
        self_bond_id,
        validator.owner_lock(),
        lock(34),
        validator.validator_id(),
        validator.penalty_generation(),
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();

    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            self_bond,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![ValidatorPositionIndexUpdate::new(
            validator_id,
            index_update,
        )]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store)
}

fn snapshot_for_epoch(
    profile: ConsensusProfile,
    source: ResolvedFinalizedState,
    pos: &PosState,
    store: &PosMemoryNodeStore,
    epoch: u64,
) -> (EpochSnapshot, crate::CommitteeMembers) {
    EpochSnapshot::derive_for_epoch(
        profile.into(),
        source,
        pos,
        store.validator_reader(),
        store.position_reader(),
        store.validator_reader(),
        epoch,
    )
    .unwrap()
}

fn candidate(
    profile: ConsensusProfile,
    previous: ResolvedFinalizedState,
    committee: &ActiveCommittee,
    pos: &PosState,
) -> CutCandidate {
    let previous_head = previous.head();
    let state = state(
        profile,
        previous_head.height() + 1,
        pos,
        50,
        Hash384([51; 48]),
    );
    CutCandidate::new(
        CutCommitment::new(
            previous_head.chain_id(),
            previous_head.protocol_version(),
            previous_head.height() + 1,
            previous_head.pacing_slot() + 1,
            previous_head.cut_id(),
            Hash384([52; 48]),
            Hash384([53; 48]),
            state.root(),
            committee.validator_set_id(),
            previous_head.params_hash(),
            no_transition_id(),
            Hash384([54; 48]),
            Hash384([55; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

fn certificate(candidate: CutCandidate, key: &MlDsa65KeygenSeed) -> Certificate {
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        key,
        [55; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

fn finalized_fixture() -> (
    crate::ConsensusCutVerifier,
    ResolvedFinalizedState,
    ResolvedFinalizedState,
    EpochSnapshot,
    crate::CommitteeMembers,
    crate::ActiveCommittee,
    PosState,
    MlDsa65KeygenSeed,
) {
    let limits = crate::CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    };
    let profile = crate::cut::profile_tests::profile(limits);
    let key = MlDsa65KeygenSeed::from_bytes([30; 32]);
    let (pos, store) = stake_state(&key);
    let source_height = profile.epoch_rules().cuts_per_epoch() - 2;
    let source_state = state(profile, source_height, &pos, 40, Hash384([48; 48]));
    let rules = profile.execution_rules();
    let provisional_source = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            source_height,
            Hash384([41; 48]),
            source_state.root(),
            Hash384([42; 48]),
            profile.params_hash(),
        ),
        source_state,
    )
    .unwrap();
    let (provisional_snapshot, _) =
        snapshot_for_epoch(profile, provisional_source, &pos, &store, 1);
    let genesis = crate::GenesisDescriptor::new(
        profile,
        Hash384([43; 48]),
        Hash384([43; 48]),
        provisional_snapshot.committee().validator_set_id(),
    )
    .unwrap();
    let verifier = crate::ConsensusCutVerifier::new(profile.into(), genesis).unwrap();
    let source = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            source_height,
            Hash384([43; 48]),
            source_state.root(),
            provisional_snapshot.committee().validator_set_id(),
            profile.params_hash(),
        ),
        source_state,
    )
    .unwrap();
    let (snapshot, members) = snapshot_for_epoch(profile, source, &pos, &store, 1);
    let committee = snapshot
        .resolve_committee(profile.into(), &members)
        .unwrap();
    let predecessor_height = profile.epoch_rules().cuts_per_epoch() - 1;
    let predecessor_state = state(profile, predecessor_height, &pos, 45, Hash384([49; 48]));
    let predecessor = ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            predecessor_height,
            Hash384([44; 48]),
            predecessor_state.root(),
            snapshot.committee().validator_set_id(),
            profile.params_hash(),
        ),
        predecessor_state,
    )
    .unwrap();
    (
        verifier,
        source,
        predecessor,
        snapshot,
        members,
        committee,
        pos,
        key,
    )
}

#[test]
fn resolver_authenticates_the_predecessor_state_before_the_boundary_handoff_gate() {
    let (verifier, source, previous, snapshot, members, committee, pos, key) = finalized_fixture();
    let request = EpochSnapshotRequest::new(verifier.rules().genesis().into(), previous).unwrap();
    let resolver = StaticResolver {
        snapshot: &snapshot,
        members: &members,
        epoch_state_root: request.epoch_state_root(),
        source: EpochSnapshotSource::finalized(source),
    };
    let candidate = candidate(verifier.rules().genesis(), previous, &committee, &pos);

    assert_eq!(
        verifier.verify(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &resolver,
        ),
        Err(crate::ConsensusCutVerifierError::EpochHandoffRequired)
    );

    assert_eq!(request.finalized(), previous);
    assert_eq!(
        request.candidate_height(),
        previous.head().height().checked_add(1).unwrap()
    );
    assert_eq!(request.expected_epoch(), snapshot.epoch());
    assert_eq!(snapshot.source_height(), source.head().height());
}

#[test]
fn genesis_epoch_uses_the_explicit_genesis_origin() {
    let limits = crate::CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    };
    let profile = crate::cut::profile_tests::profile(limits);
    let key = MlDsa65KeygenSeed::from_bytes([60; 32]);
    let (pos, store) = stake_state(&key);
    let (snapshot, members) = EpochSnapshot::derive_genesis(
        profile,
        &pos,
        store.validator_reader(),
        store.position_reader(),
    )
    .unwrap();
    let committee = snapshot
        .resolve_committee(profile.into(), &members)
        .unwrap();
    let genesis_state = state(profile, 0, &pos, 61, Hash384([62; 48]));
    let genesis = crate::GenesisDescriptor::new(
        profile,
        Hash384([63; 48]),
        genesis_state.root(),
        snapshot.committee().validator_set_id(),
    )
    .unwrap();
    let verifier = crate::ConsensusCutVerifier::new(profile.into(), genesis).unwrap();
    let previous = ResolvedFinalizedState::new(
        profile.into(),
        verifier.genesis().finalized_head(),
        genesis_state,
    )
    .unwrap();
    let resolver = StaticResolver {
        snapshot: &snapshot,
        members: &members,
        epoch_state_root: previous.state().epoch_state_root(),
        source: EpochSnapshotSource::genesis(genesis_state),
    };
    let candidate = candidate(verifier.rules().genesis(), previous, &committee, &pos);

    let certified = verifier
        .verify(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &resolver,
        )
        .unwrap();

    assert_eq!(snapshot.epoch(), 0);
    assert_eq!(certified.head().height(), 1);
}

#[test]
fn resolver_cannot_substitute_another_epoch_state_root() {
    let (verifier, source, previous, snapshot, members, committee, pos, key) = finalized_fixture();
    let resolver = StaticResolver {
        snapshot: &snapshot,
        members: &members,
        epoch_state_root: Hash384([99; 48]),
        source: EpochSnapshotSource::finalized(source),
    };
    let candidate = candidate(verifier.rules().genesis(), previous, &committee, &pos);

    assert_eq!(
        verifier.verify(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &resolver,
        ),
        Err(crate::ConsensusCutVerifierError::EpochSnapshot(
            EpochSnapshotResolutionError::EpochStateRoot
        ))
    );
}

#[test]
fn resolver_rejects_a_snapshot_from_another_finalized_state() {
    let (verifier, source, previous, _snapshot, _members, _committee, pos, key) =
        finalized_fixture();
    let foreign_state = state(
        verifier.rules().genesis(),
        source.state().height(),
        &pos,
        90,
        Hash384([48; 48]),
    );
    let rules = verifier.rules().genesis().execution_rules();
    let foreign_source = ResolvedFinalizedState::new(
        verifier.rules().genesis().into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            source.head().height(),
            Hash384([91; 48]),
            foreign_state.root(),
            Hash384([92; 48]),
            verifier.rules().genesis().params_hash(),
        ),
        foreign_state,
    )
    .unwrap();
    let (foreign_snapshot, foreign_members) = {
        let seeded = MlDsa65KeygenSeed::from_bytes([30; 32]);
        let (_, store) = stake_state(&seeded);
        snapshot_for_epoch(verifier.rules().genesis(), foreign_source, &pos, &store, 1)
    };
    let foreign_committee = foreign_snapshot
        .resolve_committee(verifier.rules().genesis().into(), &foreign_members)
        .unwrap();
    let resolver = StaticResolver {
        snapshot: &foreign_snapshot,
        members: &foreign_members,
        epoch_state_root: previous.state().epoch_state_root(),
        source: EpochSnapshotSource::finalized(source),
    };
    let candidate = candidate(
        verifier.rules().genesis(),
        previous,
        &foreign_committee,
        &pos,
    );

    assert_eq!(
        verifier.verify(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &resolver,
        ),
        Err(crate::ConsensusCutVerifierError::EpochSnapshot(
            EpochSnapshotResolutionError::Snapshot(EpochSnapshotError::SourceMismatch)
        ))
    );
}

#[test]
fn resolver_rejects_a_snapshot_with_the_wrong_origin_state() {
    let (verifier, _source, previous, snapshot, members, committee, pos, key) = finalized_fixture();
    let resolver = StaticResolver {
        snapshot: &snapshot,
        members: &members,
        epoch_state_root: previous.state().epoch_state_root(),
        source: EpochSnapshotSource::finalized(previous),
    };
    let candidate = candidate(verifier.rules().genesis(), previous, &committee, &pos);

    assert_eq!(
        verifier.verify(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &resolver,
        ),
        Err(crate::ConsensusCutVerifierError::EpochSnapshot(
            EpochSnapshotResolutionError::Snapshot(EpochSnapshotError::SourceMismatch)
        ))
    );
}
