use super::*;
use crate::ConsensusProfile;
use crate::{CommitteeLimits, ValueRoot};
use tenrai_primitives::Hash384;

fn limits() -> CommitteeLimits {
    CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    }
}

fn state(profile: ConsensusProfile) -> StateCommitment {
    state_with_params_hash(profile, profile.params_hash())
}

fn state_with_params_hash(profile: ConsensusProfile, params_hash: Hash384) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        4,
        ValueRoot::new(Hash384([1; 48]), 0),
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
        Hash384([13; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        params_hash,
    )
}

fn head(profile: ConsensusProfile, state: StateCommitment) -> FinalizedHead {
    head_with_params_hash(profile, state, profile.params_hash())
}

fn head_with_params_hash(
    profile: ConsensusProfile,
    state: StateCommitment,
    params_hash: Hash384,
) -> FinalizedHead {
    let rules = profile.execution_rules();
    FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        state.height(),
        Hash384([12; 48]),
        state.root(),
        Hash384([13; 48]),
        params_hash,
    )
}

#[test]
fn resolved_state_binds_head_state_and_profile() {
    let profile = super::super::profile_tests::profile(limits());
    let state = state(profile);
    let head = head(profile, state);

    let resolved = ResolvedFinalizedState::new(profile.into(), head, state).unwrap();
    assert_eq!(resolved.head(), head);
    assert_eq!(resolved.state(), state);

    let bad_head = FinalizedHead::test_head(
        head.chain_id(),
        head.protocol_version(),
        head.height(),
        head.cut_id(),
        Hash384([14; 48]),
        head.validator_set_id(),
        head.params_hash(),
    );
    assert_eq!(
        ResolvedFinalizedState::new(profile.into(), bad_head, state),
        Err(ResolvedFinalizedStateError::StateRoot)
    );
}

#[test]
fn resolved_state_rejects_a_different_pos_rules_profile_hash() {
    let profile = super::super::profile_tests::profile(limits());
    let different_rules_hash = profile.params_hash_for_test_with_pos_rules_version(0);
    let other_state = state_with_params_hash(profile, different_rules_hash);
    let other_head = head_with_params_hash(profile, other_state, different_rules_hash);

    assert_eq!(
        ResolvedFinalizedState::new(profile.into(), other_head, other_state),
        Err(ResolvedFinalizedStateError::Parameters)
    );
}
