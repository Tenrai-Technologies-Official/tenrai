use super::*;
use crate::ConsensusProfile;
use crate::pos::PendingExitQueue;
use crate::{
    ActiveValidator, CommitteeLimits, CutCommitment, FinalizedHead, StateCommitment, ValueRoot,
    no_transition_id,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 8,
        required_coverage_bps: 10_000,
    })
}

fn committee(profile: ConsensusProfile, marker: u8, weight: u128) -> ActiveCommittee {
    assert!(weight > 1);
    ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        weight,
        vec![
            ActiveValidator {
                validator_id: Hash384([marker; 48]),
                consensus_public_key: [marker; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: crate::test_support::validator_endpoint(marker),
                weight: weight - 1,
            },
            ActiveValidator {
                validator_id: Hash384([marker.wrapping_add(1); 48]),
                consensus_public_key: [marker.wrapping_add(1); MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: crate::test_support::validator_endpoint(marker.wrapping_add(1)),
                weight: 1,
            },
        ],
        profile.committee_limits(),
    )
    .unwrap()
}

fn state(
    profile: ConsensusProfile,
    height: u64,
    priority_root: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        PendingExitQueue::empty().root(),
        priority_root,
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(11); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        profile.params_hash(),
    )
}

fn predecessor(
    profile: ConsensusProfile,
    height: u64,
    priority: &ProposerPriorityState,
    committee: &ActiveCommittee,
) -> ResolvedFinalizedState {
    let state = state(profile, height, priority.root(), 20);
    let rules = profile.execution_rules();
    ResolvedFinalizedState::new(
        profile.into(),
        FinalizedHead::test_head(
            rules.chain_id(),
            rules.protocol_version(),
            height,
            Hash384([21; 48]),
            state.root(),
            committee.validator_set_id(),
            profile.params_hash(),
        ),
        state,
    )
    .unwrap()
}

fn candidate(
    profile: ConsensusProfile,
    predecessor: ResolvedFinalizedState,
    incoming: &ActiveCommittee,
    priority_root: Hash384,
) -> CutCandidate {
    let previous = predecessor.head();
    let height = previous.height() + 1;
    let state = state(profile, height, priority_root, 40);
    CutCandidate::new(
        CutCommitment::new(
            previous.chain_id(),
            previous.protocol_version(),
            height,
            previous.pacing_slot() + 1,
            previous.cut_id(),
            Hash384([41; 48]),
            Hash384([42; 48]),
            state.root(),
            incoming.validator_set_id(),
            profile.params_hash(),
            no_transition_id(),
            Hash384([43; 48]),
            Hash384([44; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

#[test]
fn ordinary_cut_advances_the_committed_schedule_once() {
    let profile = profile();
    let committee = committee(profile, 1, 100);
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let predecessor = predecessor(profile, 0, &priority, &committee);
    let expected = priority.advance(&committee).unwrap();
    let cut = candidate(profile, predecessor, &committee, expected.next().root());

    let transition = ProposerPriorityTransition::prepare(
        profile.into(),
        predecessor,
        &priority,
        &committee,
        &committee,
        cut,
    )
    .unwrap();

    assert_eq!(transition.leader(), expected.leader());
    assert_eq!(transition.successor(), expected.next());
    assert!(!transition.is_epoch_activation());
}

#[test]
fn ordinary_cut_cannot_change_committees_or_skip_a_priority_step() {
    let profile = profile();
    let outgoing = committee(profile, 2, 100);
    let incoming = committee(profile, 3, 100);
    let priority = ProposerPriorityState::for_activated_committee(&outgoing).unwrap();
    let predecessor = predecessor(profile, 0, &priority, &outgoing);
    let cut = candidate(profile, predecessor, &incoming, priority.root());

    assert_eq!(
        ProposerPriorityTransition::prepare(
            profile.into(),
            predecessor,
            &priority,
            &outgoing,
            &incoming,
            cut,
        ),
        Err(ProposerPriorityTransitionError::UnexpectedCommitteeChange)
    );

    let valid_cut = candidate(profile, predecessor, &outgoing, priority.root());
    assert_eq!(
        ProposerPriorityTransition::prepare(
            profile.into(),
            predecessor,
            &priority,
            &outgoing,
            &outgoing,
            valid_cut,
        ),
        Err(ProposerPriorityTransitionError::SuccessorRoot)
    );
}

#[test]
fn epoch_activation_resets_before_advancing_the_incoming_schedule() {
    let profile = profile();
    let outgoing = committee(profile, 4, 100);
    let incoming = committee(profile, 5, 100);
    let priority = ProposerPriorityState::for_activated_committee(&outgoing)
        .unwrap()
        .advance(&outgoing)
        .unwrap()
        .into_next();
    let boundary = profile.epoch_rules().cuts_per_epoch();
    let predecessor = predecessor(profile, boundary - 1, &priority, &outgoing);
    let expected = ProposerPriorityState::for_activated_committee(&incoming)
        .unwrap()
        .advance(&incoming)
        .unwrap();
    let cut = candidate(profile, predecessor, &incoming, expected.next().root());

    let transition = ProposerPriorityTransition::prepare(
        profile.into(),
        predecessor,
        &priority,
        &outgoing,
        &incoming,
        cut,
    )
    .unwrap();

    assert!(transition.is_epoch_activation());
    assert_eq!(transition.leader(), expected.leader());
    assert_eq!(transition.successor(), expected.next());
}

#[test]
fn altered_priority_roots_fail_closed() {
    let profile = profile();
    let committee = committee(profile, 6, 100);
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let predecessor = predecessor(profile, 0, &priority, &committee);
    let expected = priority.advance(&committee).unwrap();
    let expected_cut = candidate(profile, predecessor, &committee, expected.next().root());

    let invalid_cut = candidate(profile, predecessor, &committee, Hash384([71; 48]));
    assert_eq!(
        ProposerPriorityTransition::prepare(
            profile.into(),
            predecessor,
            &priority,
            &committee,
            &committee,
            invalid_cut,
        ),
        Err(ProposerPriorityTransitionError::SuccessorRoot)
    );

    let wrong_priority = ProposerPriorityState::from_priorities(&committee, &[1, -1]).unwrap();
    assert_eq!(
        ProposerPriorityTransition::prepare(
            profile.into(),
            predecessor,
            &wrong_priority,
            &committee,
            &committee,
            expected_cut,
        ),
        Err(ProposerPriorityTransitionError::PredecessorRoot)
    );
}
