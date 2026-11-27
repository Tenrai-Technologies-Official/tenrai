use super::*;
use crate::{StakePositionKind, StakePositionLifecycle, ValidatorLifecycle};
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn validator(marker: u8, lifecycle: ValidatorLifecycle) -> ValidatorRecord {
    ValidatorRecord::new(
        hash(marker),
        lock(marker),
        0,
        0,
        [marker; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(marker),
        self_position_id(marker),
        lifecycle,
        0,
        None,
    )
    .unwrap()
}

fn validator_with_commission(
    marker: u8,
    lifecycle: ValidatorLifecycle,
    commission_bps: u16,
) -> ValidatorRecord {
    let live_position_index_root =
        crate::patricia::StateMap::new(crate::patricia::maps::VALIDATOR_POSITION_INDEX_MAP).root();
    ValidatorRecord::new_with_position_index_and_commission(
        hash(marker),
        lock(marker),
        0,
        0,
        [marker; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(marker),
        self_position_id(marker),
        live_position_index_root,
        lifecycle,
        0,
        None,
        commission_bps,
    )
    .unwrap()
}

fn self_position_id(validator_marker: u8) -> Hash384 {
    hash(validator_marker.wrapping_add(100))
}

fn position(
    marker: u8,
    validator_marker: u8,
    principal: u128,
    lifecycle: StakePositionLifecycle,
) -> StakePositionRecord {
    StakePositionRecord::new(
        hash(marker),
        lock(validator_marker),
        lock(marker),
        hash(validator_marker),
        0,
        principal,
        0,
        if hash(marker) == self_position_id(validator_marker) {
            StakePositionKind::SelfBond
        } else {
            StakePositionKind::Delegated
        },
        lifecycle,
    )
    .unwrap()
}

fn eligibility(epoch: u64, validators: &[ValidatorRecord]) -> StakeRewardEligibility {
    StakeRewardEligibility::from_qualified_members(
        epoch,
        validators.iter().map(ValidatorRecord::validator_id),
    )
    .unwrap()
}

#[test]
fn eligibility_rejects_noncanonical_member_sets() {
    assert_eq!(
        StakeRewardEligibility::from_qualified_members(4, [Hash384::ZERO]),
        Err(StakePayoutError::ZeroEligibleValidator)
    );
    assert_eq!(
        StakeRewardEligibility::from_qualified_members(4, [hash(1), hash(1)]),
        Err(StakePayoutError::DuplicateEligibleValidator)
    );
}

#[test]
fn a_pool_is_split_across_validators_then_their_positions() {
    let validators = vec![
        validator(1, ValidatorLifecycle::Eligible),
        validator(2, ValidatorLifecycle::Eligible),
    ];
    let positions = vec![
        position(101, 1, 100, StakePositionLifecycle::Bonded),
        position(11, 1, 300, StakePositionLifecycle::Bonded),
        position(102, 2, 600, StakePositionLifecycle::Bonded),
    ];

    let shares =
        distribute_stake_rewards(1_000, &eligibility(0, &validators), &validators, &positions)
            .unwrap();
    assert_eq!(shares.len(), 3);
    assert_eq!(
        shares.iter().map(|share| share.atoms).sum::<u128>(),
        1_000,
        "the split is exact"
    );

    let by_position: std::collections::BTreeMap<_, _> = shares
        .iter()
        .map(|share| (share.position_id, share.atoms))
        .collect();
    // Validator 1 holds 400 of 1000 and splits it 100:300 internally.
    assert_eq!(by_position[&hash(101)], 100);
    assert_eq!(by_position[&hash(11)], 300);
    assert_eq!(by_position[&hash(102)], 600);
}

#[test]
fn only_qc_qualified_validators_receive_rewards() {
    let validators = vec![
        validator(1, ValidatorLifecycle::Eligible).with_last_heartbeat_epoch(1),
        validator(2, ValidatorLifecycle::Eligible),
    ];
    let positions = vec![
        position(101, 1, 500, StakePositionLifecycle::Bonded),
        position(102, 2, 500, StakePositionLifecycle::Bonded),
    ];

    let eligibility = StakeRewardEligibility::from_qualified_members(4, [hash(1)]).unwrap();
    let shares = distribute_stake_rewards(1_000, &eligibility, &validators, &positions).unwrap();
    let by_position: std::collections::BTreeMap<_, _> = shares
        .iter()
        .map(|share| (share.position_id, share.atoms))
        .collect();
    assert_eq!(by_position, [(hash(101), 1_000)].into());
    assert_eq!(
        eligible_weight(&eligibility, &validators, &positions).unwrap(),
        500
    );
}

#[test]
fn a_qc_member_waits_for_its_source_activation_epoch() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible).with_eligible_after_epoch(5)];
    let positions = vec![position(101, 1, 500, StakePositionLifecycle::Bonded)];
    let eligibility = StakeRewardEligibility::from_qualified_members(4, [hash(1)]).unwrap();

    assert_eq!(
        distribute_stake_rewards(1_000, &eligibility, &validators, &positions),
        Err(StakePayoutError::NoEligibleStake)
    );
}

#[test]
fn a_source_without_qc_qualified_stake_has_no_allocation() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible).with_last_heartbeat_epoch(0)];
    let positions = vec![position(101, 1, 500, StakePositionLifecycle::Bonded)];
    let eligibility =
        StakeRewardEligibility::from_qualified_members(3, Vec::<Hash384>::new()).unwrap();

    assert_eq!(
        distribute_stake_rewards(1_000, &eligibility, &validators, &positions),
        Err(StakePayoutError::NoEligibleStake)
    );
    assert_eq!(
        eligible_weight(&eligibility, &validators, &positions),
        Err(StakePayoutError::NoEligibleStake)
    );
}

#[test]
fn an_exit_requested_position_is_excluded_from_the_next_reward_snapshot() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible)];
    let positions = vec![
        position(101, 1, 500, StakePositionLifecycle::Bonded),
        position(
            11,
            1,
            500,
            StakePositionLifecycle::ExitRequested {
                exit_request_height: 4,
            },
        ),
    ];
    let shares =
        distribute_stake_rewards(1_000, &eligibility(0, &validators), &validators, &positions)
            .unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].position_id, hash(101));
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), 1_000);
    assert_eq!(
        eligible_weight(&eligibility(0, &validators), &validators, &positions),
        Ok(500)
    );
}

#[test]
fn an_open_pool_keeps_the_entitlements_of_its_source_snapshot() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible)];
    let source_positions = vec![
        position(101, 1, 500, StakePositionLifecycle::Bonded),
        position(11, 1, 500, StakePositionLifecycle::Bonded),
    ];
    let source_shares = distribute_stake_rewards(
        1_000,
        &eligibility(0, &validators),
        &validators,
        &source_positions,
    )
    .unwrap();

    let after_exit = vec![
        source_positions[0],
        position(
            11,
            1,
            500,
            StakePositionLifecycle::ExitRequested {
                exit_request_height: 4,
            },
        ),
    ];
    let later_shares = distribute_stake_rewards(
        1_000,
        &eligibility(0, &validators),
        &validators,
        &after_exit,
    )
    .unwrap();

    assert_eq!(source_shares.len(), 2);
    assert_eq!(source_shares[0].atoms, 500);
    assert_eq!(source_shares[1].atoms, 500);
    assert_eq!(later_shares.len(), 1);
    assert_eq!(later_shares[0].position_id, hash(101));
    assert_eq!(later_shares[0].atoms, 1_000);
}

#[test]
fn a_checkpoint_rebuilds_the_exact_share_before_an_exit() {
    let validators = vec![
        validator(1, ValidatorLifecycle::Eligible),
        validator(2, ValidatorLifecycle::Eligible),
    ];
    let positions = vec![
        position(101, 1, 1, StakePositionLifecycle::Bonded),
        position(11, 1, 2, StakePositionLifecycle::Bonded),
        position(102, 2, 4, StakePositionLifecycle::Bonded),
    ];
    let full =
        distribute_stake_rewards(1_001, &eligibility(0, &validators), &validators, &positions)
            .unwrap();
    let prefix: Vec<_> = full
        .iter()
        .copied()
        .map(|share| share.atoms_at(413).unwrap())
        .collect();

    assert_eq!(prefix.iter().sum::<u128>(), 413);
    assert!(
        full.iter()
            .zip(&prefix)
            .all(|(share, before_exit)| *before_exit <= share.atoms)
    );
}

#[test]
fn checkpoint_reconstruction_is_independent_of_payout_order() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible)];
    let positions = vec![
        position(101, 1, 3, StakePositionLifecycle::Bonded),
        position(11, 1, 5, StakePositionLifecycle::Bonded),
        position(12, 1, 7, StakePositionLifecycle::Bonded),
    ];
    let shares =
        distribute_stake_rewards(997, &eligibility(0, &validators), &validators, &positions)
            .unwrap();
    let first: std::collections::BTreeMap<_, _> = shares
        .iter()
        .copied()
        .map(|share| (share.position_id, share.atoms_at(331).unwrap()))
        .collect();
    let replay: std::collections::BTreeMap<_, _> = shares
        .iter()
        .rev()
        .copied()
        .map(|share| (share.position_id, share.atoms_at(331).unwrap()))
        .collect();

    assert_eq!(first, replay);
    assert_eq!(first.values().sum::<u128>(), 331);
}

#[test]
fn a_snapshot_without_eligible_stake_is_refused() {
    let validators = vec![validator(1, ValidatorLifecycle::ExitRequested)];
    let positions = vec![position(101, 1, 500, StakePositionLifecycle::Bonded)];
    assert_eq!(
        distribute_stake_rewards(1_000, &eligibility(3, &validators), &validators, &positions),
        Err(StakePayoutError::NoEligibleStake)
    );
    assert_eq!(
        eligible_weight(&eligibility(3, &validators), &validators, &positions),
        Err(StakePayoutError::NoEligibleStake)
    );
}

#[test]
fn a_reward_always_goes_to_the_positions_own_reward_lock() {
    let validators = vec![validator(1, ValidatorLifecycle::Eligible)];
    let positions = vec![position(101, 1, 500, StakePositionLifecycle::Bonded)];
    let shares =
        distribute_stake_rewards(100, &eligibility(0, &validators), &validators, &positions)
            .unwrap();
    assert_eq!(
        shares[0].reward_lock,
        lock(101),
        "the source share keeps its own reward lock before settlement"
    );
}

#[test]
fn the_split_is_exact_over_many_positions() {
    let validators: Vec<_> = (1_u8..=4)
        .map(|marker| validator(marker, ValidatorLifecycle::Eligible))
        .collect();
    let mut positions: Vec<_> = (1_u8..=4)
        .map(|validator_marker| {
            position(
                validator_marker.wrapping_add(100),
                validator_marker,
                u128::from(validator_marker),
                StakePositionLifecycle::Bonded,
            )
        })
        .collect();
    positions.extend((0_u8..60).map(|index| {
        position(
            150_u8.wrapping_add(index),
            (index % 4) + 1,
            u128::from(index) + 5,
            StakePositionLifecycle::Bonded,
        )
    }));

    let amount = 2_000_000_000_000_000_u128;
    let shares = distribute_stake_rewards(
        amount,
        &eligibility(0, &validators),
        &validators,
        &positions,
    )
    .unwrap();
    assert_eq!(shares.len(), 64);
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), amount);
}

fn share(
    validator_marker: u8,
    position_marker: u8,
    atoms: u128,
    commission_bps: u16,
    is_self_bond: bool,
) -> StakePositionShare {
    StakePositionShare {
        validator_id: hash(validator_marker),
        position_id: hash(position_marker),
        reward_lock: lock(position_marker),
        principal_atoms: 1,
        atoms,
        commission_bps,
        is_self_bond,
        commission_enabled: true,
        total_weight: 1,
        validator_weight_before: 0,
        validator_weight: 1,
        position_weight_before: 0,
    }
}

#[test]
fn one_percent_commission_moves_only_the_delegated_fee_to_the_self_bond() {
    let mut shares = vec![
        share(1, 101, 100, 100, true),
        share(1, 11, 10_001, 100, false),
    ];

    apply_delegator_commissions(&mut shares).unwrap();

    assert_eq!(shares[0].atoms, 200, "self reward plus 1% of delegation");
    assert_eq!(shares[1].atoms, 9_901);
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), 10_101);
    assert_eq!(shares[0].reward_lock, lock(101));
}

#[test]
fn ten_percent_commission_uses_floor_rounding_and_keeps_the_self_gross() {
    let mut shares = vec![
        share(1, 101, 99, 1_000, true),
        share(1, 11, 10_009, 1_000, false),
    ];

    apply_delegator_commissions(&mut shares).unwrap();

    assert_eq!(
        shares[0].atoms, 1_099,
        "99 self atoms plus floor(10009 / 10)"
    );
    assert_eq!(shares[1].atoms, 9_009);
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), 10_108);
}

#[test]
fn commission_is_charged_once_across_split_delegations() {
    let mut shares = vec![share(1, 200, 0, 1_000, true)];
    shares.extend((1_u8..=100).map(|marker| share(1, marker, 9, 1_000, false)));

    apply_delegator_commissions(&mut shares).unwrap();

    assert_eq!(shares[0].atoms, 90);
    assert_eq!(
        shares.iter().skip(1).map(|share| share.atoms).sum::<u128>(),
        810
    );
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), 900);
}

#[test]
fn commission_uses_the_post_exit_checkpoint_share() {
    let mut shares = vec![
        share(1, 101, 91, 1_000, true),
        // This is the gross share already reduced by the exit checkpoint.
        share(1, 11, 450, 1_000, false),
    ];

    apply_delegator_commissions(&mut shares).unwrap();

    assert_eq!(shares[0].atoms, 136);
    assert_eq!(shares[1].atoms, 405);
}

#[test]
fn a_frozen_source_rate_cannot_be_retroactively_changed() {
    let mut old_source = vec![
        share(1, 101, 100, 100, true),
        share(1, 11, 1_000, 100, false),
    ];
    let mut later_source = vec![
        share(1, 101, 100, 1_000, true),
        share(1, 11, 1_000, 1_000, false),
    ];

    apply_delegator_commissions(&mut old_source).unwrap();
    apply_delegator_commissions(&mut later_source).unwrap();

    assert_eq!(old_source[0].atoms, 110);
    assert_eq!(old_source[1].atoms, 990);
    assert_eq!(later_source[0].atoms, 200);
    assert_eq!(later_source[1].atoms, 900);
}

#[test]
fn zero_commission_leaves_the_delegated_reward_with_its_owner() {
    let validators = vec![validator_with_commission(
        1,
        ValidatorLifecycle::Eligible,
        0,
    )];
    let positions = vec![
        position(101, 1, 100, StakePositionLifecycle::Bonded),
        position(11, 1, 900, StakePositionLifecycle::Bonded),
    ];
    let mut shares =
        distribute_stake_rewards(1_000, &eligibility(0, &validators), &validators, &positions)
            .unwrap();

    apply_delegator_commissions(&mut shares).unwrap();

    let by_position: std::collections::BTreeMap<_, _> = shares
        .iter()
        .map(|share| (share.position_id, share.atoms))
        .collect();
    assert_eq!(by_position, [(hash(101), 100), (hash(11), 900)].into());
}

#[test]
fn distribution_copies_the_commission_from_its_source_validator() {
    let positions = vec![
        position(101, 1, 100, StakePositionLifecycle::Bonded),
        position(11, 1, 900, StakePositionLifecycle::Bonded),
    ];
    let early = vec![validator_with_commission(
        1,
        ValidatorLifecycle::Eligible,
        100,
    )];
    let later = vec![validator_with_commission(
        1,
        ValidatorLifecycle::Eligible,
        1_000,
    )];

    let early_shares =
        distribute_stake_rewards(1_000, &eligibility(0, &early), &early, &positions).unwrap();
    let later_shares =
        distribute_stake_rewards(1_000, &eligibility(0, &later), &later, &positions).unwrap();

    assert!(early_shares.iter().all(|share| share.commission_bps == 100));
    assert!(
        later_shares
            .iter()
            .all(|share| share.commission_bps == 1_000)
    );
}

#[test]
fn forfeited_group_shares_do_not_create_a_commission() {
    let mut shares = vec![share(1, 101, 0, 1_000, true), share(1, 11, 0, 1_000, false)];

    apply_delegator_commissions(&mut shares).unwrap();

    assert!(shares.iter().all(|share| share.atoms == 0));
}

#[test]
fn a_slashed_validator_cannot_collect_commission_from_delegator_rewards() {
    let mut shares = vec![
        StakeShare::new(hash(1), hash(101), lock(101), 100, 1_000, true),
        StakeShare::new(hash(1), hash(11), lock(11), 1_000, 1_000, false),
    ];
    for share in &mut shares {
        share.suppress_commission();
    }

    apply_stake_share_commissions_with_rules(&mut shares, RuleSetParameters::v1()).unwrap();

    assert_eq!(shares[0].atoms, 100);
    assert_eq!(shares[1].atoms, 1_000);
    assert_eq!(shares.iter().map(|share| share.atoms).sum::<u128>(), 1_100);
}
