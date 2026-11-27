use super::*;
use crate::{ActiveValidator, CommitteeLimits};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};

fn committee(entries: &[(u16, u128)]) -> ActiveCommittee {
    committee_for_chain(9, entries)
}

fn committee_for_chain(chain_marker: u8, entries: &[(u16, u128)]) -> ActiveCommittee {
    let mut active = entries
        .iter()
        .map(|(identifier, weight)| validator(*identifier, *weight))
        .collect::<Vec<_>>();
    active.sort_unstable_by(|left, right| {
        right
            .weight
            .cmp(&left.weight)
            .then_with(|| left.validator_id.cmp(&right.validator_id))
    });
    let total = active.iter().map(|validator| validator.weight).sum();
    ActiveCommittee::new(
        Hash384([chain_marker; 48]),
        1,
        total,
        active,
        CommitteeLimits {
            max_active_validators: 256,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn validator(identifier: u16, weight: u128) -> ActiveValidator {
    let mut validator_id = [0_u8; 48];
    validator_id[..2].copy_from_slice(&identifier.to_be_bytes());
    let mut consensus_public_key = [0_u8; MLDSA65_PUBLIC_KEY_BYTES];
    consensus_public_key[..2].copy_from_slice(&identifier.to_be_bytes());
    ActiveValidator {
        validator_id: Hash384(validator_id),
        consensus_public_key,
        endpoint: crate::test_support::validator_endpoint(identifier as u8),
        weight,
    }
}

fn priorities(state: &ProposerPriorityState) -> Vec<i128> {
    state
        .entries()
        .iter()
        .map(|entry| entry.priority())
        .collect()
}

#[test]
fn committed_steps_are_stake_weighted_and_persisted() {
    let committee = committee(&[(10, 6), (20, 3), (30, 1)]);
    let start = ProposerPriorityState::for_activated_committee(&committee).unwrap();

    let first = start.advance(&committee).unwrap();
    assert_eq!(first.leader(), validator(10, 6).validator_id);
    assert_eq!(priorities(first.next()), [-4, 3, 1]);

    let second = first.next().advance(&committee).unwrap();
    assert_eq!(second.leader(), validator(20, 3).validator_id);
    assert_eq!(priorities(second.next()), [2, -4, 2]);

    let third = second.next().advance(&committee).unwrap();
    assert_eq!(third.leader(), validator(10, 6).validator_id);
    assert_eq!(priorities(third.next()), [-2, -1, 3]);
}

#[test]
fn equal_priority_ties_use_the_smallest_validator_id() {
    let committee = committee(&[(20, 10), (10, 5)]);
    let state = ProposerPriorityState::from_priorities(&committee, &[-5, 0]).unwrap();

    let advance = state.advance(&committee).unwrap();
    assert_eq!(advance.leader(), validator(10, 5).validator_id);
}

#[test]
fn centring_uses_floor_division_for_negative_means() {
    let committee = committee(&[(1, 2), (2, 1)]);
    let state = ProposerPriorityState::from_priorities(&committee, &[-1, 0]).unwrap();

    let advance = state.advance(&committee).unwrap();
    assert_eq!(advance.leader(), validator(1, 2).validator_id);
    assert_eq!(priorities(advance.next()), [-1, 2]);
}

#[test]
fn centring_clamps_only_after_the_exact_step() {
    let committee = committee(&[(1, 8), (2, 1), (3, 1)]);
    let state = ProposerPriorityState::from_priorities(&committee, &[20, 20, -20]).unwrap();

    let advance = state.advance(&committee).unwrap();
    assert_eq!(advance.leader(), validator(1, 8).validator_id);
    assert_eq!(priorities(advance.next()), [12, 15, -20]);
}

#[test]
fn wide_intermediate_sum_is_not_narrowed_before_centring() {
    let weight = 1_u128 << 111;
    let members = (1_u16..=256)
        .map(|identifier| (identifier, weight))
        .collect::<Vec<_>>();
    let committee = committee(&members);
    let bound = ProposerPriorityState::priority_bound(&committee).unwrap();
    assert_eq!(bound, 1_i128 << 120);

    let state = ProposerPriorityState::from_priorities(&committee, &vec![bound; 256]).unwrap();
    let advance = state.advance(&committee).unwrap();
    assert_eq!(advance.leader(), validator(1, weight).validator_id);
    assert!(
        priorities(advance.next())
            .iter()
            .all(|priority| priority.unsigned_abs() <= bound.unsigned_abs())
    );
}

#[test]
fn state_rejects_committee_weight_outside_the_manifest_headroom() {
    let committee = committee(&[(1, 1_u128 << 120)]);
    assert_eq!(
        ProposerPriorityState::for_activated_committee(&committee),
        Err(ProposerPriorityError::WeightRange)
    );
}

#[test]
fn state_rejects_an_oversized_eligible_set_even_if_active_weight_fits() {
    let total_eligible_weight = 1_u128 << 120;
    let active = vec![validator(1, total_eligible_weight - 1)];
    let committee = ActiveCommittee::new(
        Hash384([9; 48]),
        1,
        total_eligible_weight,
        active,
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 9_999,
        },
    )
    .unwrap();

    assert_eq!(
        ProposerPriorityState::for_activated_committee(&committee),
        Err(ProposerPriorityError::WeightRange)
    );
}

#[test]
fn record_binds_the_active_descriptor_and_signed_priorities() {
    let committee = committee(&[(10, 6), (20, 3), (30, 1)]);
    let state = ProposerPriorityState::from_priorities(&committee, &[-4, 3, 1]).unwrap();
    let bytes = state.to_bytes();
    assert_eq!(
        bytes.len(),
        PROPOSER_PRIORITY_RECORD_HEADER_BYTES + 3 * PROPOSER_PRIORITY_ENTRY_BYTES
    );
    assert_eq!(
        ProposerPriorityState::from_bytes(&bytes, &committee),
        Ok(state.clone())
    );
    assert_eq!(bytes[PROPOSER_PRIORITY_RECORD_HEADER_BYTES + 48], 0xff);
    assert!(state.verify_root(state.root()).is_ok());
    assert_eq!(
        state.root().to_hex(),
        "0a0ff51c0604511440be2864095490c9d79e3169a4846da26c94337f6fa53d3b244e4af209b0c1e93e068326e82fea0d"
    );

    let other_descriptor = committee_for_chain(10, &[(10, 6), (20, 3), (30, 1)]);
    assert_eq!(
        state.validate_against(&other_descriptor),
        Err(ProposerPriorityError::ValidatorSetMismatch)
    );

    let mut bad_version = bytes.clone();
    bad_version[1] = 2;
    assert_eq!(
        ProposerPriorityState::from_bytes(&bad_version, &committee),
        Err(ProposerPriorityError::UnsupportedVersion)
    );

    let mut bad_priority = bytes.clone();
    let priority_offset = PROPOSER_PRIORITY_RECORD_HEADER_BYTES + 48;
    bad_priority[priority_offset..priority_offset + 16].copy_from_slice(&i128::MAX.to_be_bytes());
    assert_eq!(
        ProposerPriorityState::from_bytes(&bad_priority, &committee),
        Err(ProposerPriorityError::PriorityRange)
    );

    let mut reordered = state.to_bytes();
    let first = PROPOSER_PRIORITY_RECORD_HEADER_BYTES;
    let second = first + PROPOSER_PRIORITY_ENTRY_BYTES;
    let first_entry = reordered[first..second].to_vec();
    reordered.copy_within(second..second + PROPOSER_PRIORITY_ENTRY_BYTES, first);
    reordered[second..second + PROPOSER_PRIORITY_ENTRY_BYTES].copy_from_slice(&first_entry);
    assert_eq!(
        ProposerPriorityState::from_bytes(&reordered, &committee),
        Err(ProposerPriorityError::ValidatorMismatch)
    );

    assert_eq!(
        state.verify_root(Hash384::ZERO),
        Err(ProposerPriorityError::RootMismatch)
    );

    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        ProposerPriorityState::from_bytes(&trailing, &committee),
        Err(ProposerPriorityError::WrongLength)
    );
}

#[test]
fn view_lookup_uses_a_bounded_scratch_schedule() {
    let committee = committee(&[(10, 6), (20, 3), (30, 1)]);
    let state = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let root = state.root();
    let committed = state.advance(&committee).unwrap();

    assert_eq!(
        state.leader_for_view(&committee, 0, 1),
        Ok(committed.leader())
    );
    assert_eq!(state.root(), root);
    assert_eq!(
        state.leader_for_view(&committee, 1, 1),
        Err(ProposerPriorityError::ViewLimit)
    );
    assert_eq!(
        state.leader_for_view(&committee, u64::MAX, u64::MAX),
        Err(ProposerPriorityError::ViewOverflow)
    );
}

#[test]
fn reset_is_an_explicit_activation_operation() {
    let committee = committee(&[(10, 6), (20, 3), (30, 1)]);
    let zero = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let advanced = zero.advance(&committee).unwrap().into_next();
    assert_ne!(priorities(&advanced), vec![0, 0, 0]);

    let activated = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    assert_eq!(priorities(&activated), vec![0, 0, 0]);
    assert_eq!(activated, zero);
}

#[test]
fn zero_validator_ids_are_not_accepted_into_priority_state() {
    let active = vec![ActiveValidator {
        validator_id: Hash384::ZERO,
        consensus_public_key: [1; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: crate::test_support::validator_endpoint(1),
        weight: 1,
    }];
    let committee = ActiveCommittee::new(
        Hash384([9; 48]),
        1,
        1,
        active,
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();

    assert_eq!(
        ProposerPriorityState::for_activated_committee(&committee),
        Err(ProposerPriorityError::ZeroValidatorId)
    );
}
