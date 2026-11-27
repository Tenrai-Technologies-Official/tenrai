use super::*;
use crate::ConsensusProfile;
use crate::{
    CommitteeLimits, CutCommitment, EmissionState, FinalizedHead, StateCommitment, ValueRoot,
};
use tenrai_primitives::Hash384;

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    })
}

fn state(profile: ConsensusProfile, height: u64, emission_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([1; 48]), 0),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        PendingExitQueue::empty().root(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        emission_root,
        Hash384([12; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        profile.params_hash(),
    )
}

fn fixture() -> (
    ConsensusProfile,
    ResolvedFinalizedState,
    EmissionStateRecord,
    CutCandidate,
    EmissionStateRecord,
) {
    let profile = profile();
    let previous_record = EmissionState::new(profile.emission()).unwrap().record();
    let previous_state = state(profile, 0, previous_record.commitment());
    let rules = profile.execution_rules();
    let previous_head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        0,
        Hash384([12; 48]),
        previous_state.root(),
        Hash384([13; 48]),
        profile.params_hash(),
    );
    let predecessor =
        ResolvedFinalizedState::new(profile.into(), previous_head, previous_state).unwrap();
    let (next_state, _) = previous_record
        .state(profile.emission())
        .unwrap()
        .transition()
        .unwrap();
    let successor = next_state.record();
    let candidate_state = state(profile, 1, successor.commitment());
    let candidate = CutCandidate::new(
        CutCommitment::new(
            rules.chain_id(),
            rules.protocol_version(),
            1,
            previous_head.pacing_slot() + 1,
            previous_head.cut_id(),
            Hash384([14; 48]),
            Hash384([15; 48]),
            candidate_state.root(),
            Hash384([16; 48]),
            profile.params_hash(),
            Hash384([17; 48]),
            Hash384([18; 48]),
            Hash384([19; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        candidate_state,
    )
    .unwrap();
    (profile, predecessor, previous_record, candidate, successor)
}

#[test]
fn transition_binds_the_exact_successor_and_scheduled_split() {
    let (profile, predecessor, previous, candidate, successor) = fixture();
    let transition = PreparedEmissionTransition::prepare(
        profile.into(),
        predecessor,
        previous,
        candidate,
        successor,
    )
    .unwrap();

    let scheduled_reward = transition.scheduled_reward();
    assert_eq!(scheduled_reward.height, 1);
    assert_eq!(transition.require_candidate(candidate), Ok(()));
    assert_eq!(transition.successor(), successor);
    assert_eq!(
        scheduled_reward
            .scheduled_work_atoms
            .checked_add(scheduled_reward.scheduled_stake_atoms),
        Some(scheduled_reward.scheduled_atoms)
    );
}

#[test]
fn a_different_committee_epoch_state_cannot_change_the_scheduled_reward() {
    let (profile, predecessor, previous, candidate, successor) = fixture();
    let baseline = PreparedEmissionTransition::prepare(
        profile.into(),
        predecessor,
        previous,
        candidate,
        successor,
    )
    .unwrap();

    let state = candidate.state();
    let extended_state = StateCommitment::new(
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
        Hash384([200; 48]),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    );
    assert_ne!(extended_state.root(), state.root());

    let commitment = candidate.commitment();
    let extended_candidate = CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            extended_state.root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        extended_state,
    )
    .unwrap();

    let extended = PreparedEmissionTransition::prepare(
        profile.into(),
        predecessor,
        previous,
        extended_candidate,
        successor,
    )
    .unwrap();

    assert_eq!(extended.scheduled_reward(), baseline.scheduled_reward());
    assert_eq!(extended.successor(), baseline.successor());
}

#[test]
fn candidate_cannot_commit_another_emission_record() {
    let (profile, predecessor, previous, candidate, _) = fixture();
    let state = candidate.state();
    let altered_state = StateCommitment::new(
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
        Hash384([99; 48]),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    );
    let commitment = candidate.commitment();
    let altered_candidate = CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            altered_state.root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        altered_state,
    )
    .unwrap();
    let successor = EmissionState::new(profile.emission())
        .unwrap()
        .transition()
        .unwrap()
        .0
        .record();

    assert_eq!(
        PreparedEmissionTransition::prepare(
            profile.into(),
            predecessor,
            previous,
            altered_candidate,
            successor,
        ),
        Err(EmissionTransitionError::SuccessorRoot)
    );
}

#[test]
fn transition_cannot_be_reused_for_another_candidate() {
    let (profile, predecessor, previous, candidate, successor) = fixture();
    let transition = PreparedEmissionTransition::prepare(
        profile.into(),
        predecessor,
        previous,
        candidate,
        successor,
    )
    .unwrap();
    let commitment = candidate.commitment();
    let other = CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            Hash384([81; 48]),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        candidate.state(),
    )
    .unwrap();

    assert_eq!(
        transition.require_candidate(other),
        Err(EmissionTransitionError::CandidateMismatch)
    );
}
