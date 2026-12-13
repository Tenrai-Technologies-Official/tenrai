use super::*;
use tenrai_traidag::EpochRules;

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

#[test]
fn committee_membership_and_delegation_capacity_are_independent() {
    use tenrai_traidag::{
        ActiveValidator, ValidatorOverlayEndpoint, compiled_mainnet_trusted_genesis_finality_bundle,
    };

    let profile = compiled_mainnet_trusted_genesis_finality_bundle()
        .unwrap()
        .rules()
        .at(1);
    let mut peer = vec![0, 32];
    peer.extend([7; 32]);
    let endpoint = ValidatorOverlayEndpoint::new(vec![7; 32], peer, vec![]).unwrap();
    let member = ActiveValidator {
        validator_id: Hash384([1; 48]),
        consensus_public_key: [7; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: endpoint.clone(),
        weight: 10,
    };
    let mut set = ValidatorSet {
        height: 0,
        profile,
        committee: ActiveCommittee::new(
            Hash384([3; 48]),
            1,
            10,
            vec![member],
            profile.committee_limits(),
        )
        .unwrap(),
        live_positions: 2,
    };
    let record = |id, lifecycle| {
        ValidatorRecord::new(
            Hash384([id; 48]),
            lock(id),
            0,
            0,
            [id + 6; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
            endpoint.clone(),
            Hash384([id + 10; 48]),
            lifecycle,
            0,
            None,
        )
        .unwrap()
    };
    let leaving = record(1, ValidatorLifecycle::ExitRequested);
    let view = validator_view(&leaving, AddressNetwork::Mainnet, &set, Some(0)).unwrap();
    assert!(view.is_active && view.inactive_reasons.is_empty());
    assert!(!view.accepting_delegations);

    let standby = record(2, ValidatorLifecycle::Eligible);
    let view = validator_view(&standby, AddressNetwork::Mainnet, &set, None).unwrap();
    assert!(!view.is_active && view.inactive_reasons.is_empty());
    assert!(view.accepting_delegations);
    set.live_positions = profile.epoch_snapshot_limits().max_stake_positions();
    let full = validator_view(&standby, AddressNetwork::Mainnet, &set, None).unwrap();
    assert!(full.available_position_slots > 0);
    assert!(!full.accepting_delegations);
}

fn position(marker: u8, owner: u8) -> StakePositionRecord {
    StakePositionRecord::new(
        Hash384([marker; 48]),
        lock(owner),
        lock(owner.wrapping_add(1)),
        Hash384([0x55; 48]),
        0,
        1,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Bonded,
    )
    .unwrap()
}

#[test]
fn position_pages_are_sorted_filtered_and_exclusive_of_the_cursor() {
    let records = vec![
        position(3, 1),
        position(1, 1),
        position(2, 2),
        position(2, 1),
    ];
    let (first, more) = position_page(records, None, 2, |record| record.owner_lock() == lock(1));
    assert!(more);
    assert_eq!(
        first
            .iter()
            .map(|record| record.position_id())
            .collect::<Vec<_>>(),
        vec![Hash384([1; 48]), Hash384([2; 48])]
    );

    let records = vec![
        position(3, 1),
        position(1, 1),
        position(2, 2),
        position(2, 1),
    ];
    let (second, more) = position_page(records, Some(Hash384([2; 48])), 2, |record| {
        record.owner_lock() == lock(1)
    });
    assert!(!more);
    assert_eq!(
        second
            .iter()
            .map(|record| record.position_id())
            .collect::<Vec<_>>(),
        vec![Hash384([3; 48])]
    );
}

#[test]
fn position_page_limit_is_always_bounded() {
    assert_eq!(position_page_limit(None), 100);
    assert_eq!(position_page_limit(Some(0)), 1);
    assert_eq!(
        position_page_limit(Some(MAX_STAKE_POSITION_PAGE_LIMIT.saturating_add(1))),
        usize::from(MAX_STAKE_POSITION_PAGE_LIMIT)
    );
}

#[test]
fn a_slashed_detached_delegation_waits_for_its_withdrawal_height() {
    let record = StakePositionRecord::new(
        Hash384([1; 48]),
        lock(2),
        lock(3),
        Hash384([4; 48]),
        0,
        900,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 10,
            detached_at_height: 10,
            withdrawable_after_finalized_cut: 20,
        },
    )
    .unwrap();
    let waiting = Clock {
        head: 19,
        cut_interval_millis: 2_500,
        epochs: EpochRules::tenrai_daily(100).unwrap(),
        delay_cuts: 1_000,
        evidence_window_cuts: 10,
    };

    let view = position_view(record, AddressNetwork::Mainnet, waiting);
    assert_eq!(view.state, StakePositionState::Unbonding);
    assert_eq!(view.exit_request_height, Some(10));
    assert!(!view.future_rewards_eligible);
    assert_eq!(view.cuts_until_withdrawable, Some(1));
    assert_eq!(owned_totals(&[record], waiting), (900, 0));

    let ready = Clock {
        head: 20,
        ..waiting
    };
    assert_eq!(
        position_view(record, AddressNetwork::Mainnet, ready).state,
        StakePositionState::Withdrawable
    );
    assert_eq!(owned_totals(&[record], ready), (0, 900));
}
