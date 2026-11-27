use super::*;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{REGISTRATION_WINDOW_PROBE, directory, engine, manifest, seats};
use tenrai_primitives::Hash384;
use tenrai_traidag::{AttendanceWindow, MAX_STAKE_PAYOUT_RECORDS};

#[test]
fn payout_cache_key_survives_progress_through_a_frozen_pool() {
    let pool = StakeAccountingPool::open(7, Hash384([3; 48]), 11)
        .unwrap()
        .credit(900)
        .unwrap()
        .freeze(50, 2)
        .unwrap();
    let advanced = pool.advance(450, 1).unwrap();

    assert_eq!(
        StakePayoutCacheKey::from_pool(pool, Hash384([4; 48])),
        StakePayoutCacheKey::from_pool(advanced, Hash384([4; 48])),
        "the allocation source does not change while its payout cursor advances"
    );
    assert_ne!(
        StakePayoutCacheKey::from_pool(pool, Hash384([4; 48])),
        StakePayoutCacheKey::from_pool(advanced, Hash384([5; 48])),
        "a different source ruleset must rebuild a derived allocation"
    );
}

#[test]
fn an_active_window_without_a_closed_summary_fails_closed_after_bootstrap() {
    let active = AttendanceWindow::new(1, Hash384([1; 48]), Hash384([2; 48]), 1).unwrap();

    assert_eq!(
        reward_attendance_schedule(1, false, Some(&active), None),
        Err(StakePayoutError::AttendanceSchedule)
    );
    assert_eq!(
        reward_attendance_schedule(0, false, Some(&active), None).unwrap(),
        None
    );
    assert_eq!(
        reward_attendance_schedule(1, true, None, None).unwrap(),
        None
    );
}

#[test]
fn stake_income_accrues_into_the_interval_pool() {
    let path = directory("stake-accrual");
    let mut node = engine(&path);
    node.advance().unwrap();
    node.advance().unwrap();

    let view = node
        .chain()
        .store()
        .finalized_state(node.chain().genesis(), node.chain().rules())
        .unwrap();
    let reader = view.state_nodes();
    let pool = view
        .settlement_state()
        .unwrap()
        .stake_pool(&reader, 0)
        .unwrap()
        .expect("the first interval collects this height's stake share");
    assert!(pool.is_open(), "the interval is still running");
    assert!(pool.accrued_atoms() > 0, "the stake half is booked");
    assert_eq!(pool.distributed_atoms(), 0);

    let issuance = node.chain().issuance().unwrap();
    assert_eq!(
        issuance.stake_reserve_atoms,
        pool.accrued_atoms(),
        "every minted stake atom sits in exactly one pool"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_pool_never_holds_more_than_the_reserve_minted() {
    let path = directory("stake-reserve");
    let mut node = engine(&path);
    for _ in 0..4 {
        node.advance().unwrap();
    }

    let issuance = node.chain().issuance().unwrap();
    let view = node
        .chain()
        .store()
        .finalized_state(node.chain().genesis(), node.chain().rules())
        .unwrap();
    let reader = view.state_nodes();
    let pool = view
        .settlement_state()
        .unwrap()
        .stake_pool(&reader, 0)
        .unwrap()
        .unwrap();
    assert_eq!(pool.accrued_atoms(), issuance.stake_reserve_atoms);
    assert!(
        pool.accrued_atoms() <= issuance.minted_atoms,
        "a pool cannot exceed what was minted"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn an_open_stake_pool_keeps_its_source_binding_after_restart() {
    let path = directory("stake-pool-restart");
    let expected = {
        let mut node = engine(&path);
        node.advance().unwrap();
        node.advance().unwrap();

        let view = node
            .chain()
            .store()
            .finalized_state(node.chain().genesis(), node.chain().rules())
            .unwrap();
        let settlement = view.settlement_state().unwrap();
        let reader = view.state_nodes();
        settlement.stake_pool(&reader, 0).unwrap().unwrap()
    };

    let reopened = ChainStore::open(&path, &manifest()).unwrap();
    let view = reopened
        .store()
        .finalized_state(reopened.genesis(), reopened.rules())
        .unwrap();
    let settlement = view.settlement_state().unwrap();
    let reader = view.state_nodes();
    let pool = settlement.stake_pool(&reader, 0).unwrap().unwrap();
    assert_eq!(pool, expected);
    assert_eq!(pool.source_height(), expected.source_height());
    assert_eq!(pool.source_state_root(), expected.source_state_root());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_stake_pool_rejects_a_source_root_from_another_state() {
    let path = directory("stake-source-root");
    let node = engine(&path);
    let pool = StakeAccountingPool::open(0, Hash384([77; 48]), 0).unwrap();

    assert!(matches!(
        node.stake_records_at(pool),
        Err(CutEngineError::StakePayout(StakePayoutError::SourceState))
    ));

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_restarted_node_reads_an_accounting_source_below_its_anchor_window() {
    let path = directory("stake-source-history");
    let (pool, expected) = {
        let mut node = engine(&path);
        node.advance().unwrap();

        let source_root = {
            let store = node.chain().store();
            let locator = store
                .finalized_locator_at(node.chain().genesis(), node.chain().rules(), 1)
                .unwrap()
                .unwrap();
            store
                .finalized_state_at(node.chain().genesis(), node.chain().rules(), locator)
                .unwrap()
                .state()
                .root()
        };
        let pool = StakeAccountingPool::open(0, source_root, 1).unwrap();
        let expected = node.stake_records_at(pool).unwrap();

        for _ in 0..=REGISTRATION_WINDOW_PROBE {
            node.advance().unwrap();
        }
        (pool, expected)
    };

    let reopened = CutEngine::new(ChainStore::open(&path, &manifest()).unwrap(), seats()).unwrap();
    assert_eq!(reopened.stake_records_at(pool).unwrap(), expected);

    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cut_never_materialises_more_than_the_payout_cap() {
    let all: Vec<usize> = (0..1_500).collect();
    let group = |position: &usize| Hash384([(*position / 256) as u8; 48]);

    let (first, finishes) = payout_prefix(&all, 0, MAX_STAKE_PAYOUT_RECORDS, group).unwrap();
    assert_eq!(first.len(), MAX_STAKE_PAYOUT_RECORDS as usize);
    assert!(!finishes, "1500 positions do not fit in one cut");

    let (second, finishes) = payout_prefix(
        &all,
        MAX_STAKE_PAYOUT_RECORDS,
        MAX_STAKE_PAYOUT_RECORDS,
        group,
    )
    .unwrap();
    assert_eq!(second.len(), MAX_STAKE_PAYOUT_RECORDS as usize);
    assert!(!finishes);

    let (third, finishes) = payout_prefix(
        &all,
        2 * MAX_STAKE_PAYOUT_RECORDS,
        MAX_STAKE_PAYOUT_RECORDS,
        group,
    )
    .unwrap();
    assert_eq!(third.len(), 1_500 - 2 * MAX_STAKE_PAYOUT_RECORDS as usize);
    assert!(finishes, "the last slice settles the pool");

    let covered = first.len() + second.len() + third.len();
    assert_eq!(covered, all.len(), "every position is paid exactly once");
}

#[test]
fn a_pool_that_fits_in_one_cut_settles_immediately() {
    let all: Vec<_> = (0..10).collect();
    let (taken, finishes) =
        payout_prefix(&all, 0, MAX_STAKE_PAYOUT_RECORDS, |_| Hash384([1; 48])).unwrap();
    assert_eq!(taken.len(), 10);
    assert!(finishes);
}

#[test]
fn a_cursor_past_the_end_yields_nothing_and_still_settles() {
    let all: Vec<_> = (0..10).collect();
    let (taken, finishes) =
        payout_prefix(&all, 99, MAX_STAKE_PAYOUT_RECORDS, |_| Hash384([1; 48])).unwrap();
    assert!(taken.is_empty());
    assert!(finishes);
}

#[test]
fn a_payout_step_never_splits_a_validator_group() {
    let all: Vec<usize> = (0..600).collect();
    let group = |position: &usize| Hash384([(*position / 300) as u8; 48]);

    let (first, finishes) = payout_prefix(&all, 0, MAX_STAKE_PAYOUT_RECORDS, group).unwrap();
    assert_eq!(first.len(), 300);
    assert!(!finishes);

    let (second, finishes) = payout_prefix(&all, 300, MAX_STAKE_PAYOUT_RECORDS, group).unwrap();
    assert_eq!(second.len(), 300);
    assert!(finishes);
}

#[test]
fn a_payout_cursor_cannot_start_inside_a_validator_group() {
    let all: Vec<usize> = (0..10).collect();
    assert_eq!(
        payout_prefix(&all, 1, MAX_STAKE_PAYOUT_RECORDS, |_| Hash384([1; 48])),
        Err(StakePayoutError::ValidatorGrouping)
    );
}

#[test]
fn a_validator_group_must_fit_one_payout_step() {
    let all: Vec<usize> = (0..=MAX_STAKE_PAYOUT_RECORDS as usize).collect();
    assert_eq!(
        payout_prefix(&all, 0, MAX_STAKE_PAYOUT_RECORDS, |_| Hash384([1; 48])),
        Err(StakePayoutError::PayoutGroupTooLarge)
    );
}

#[test]
fn an_exit_uses_the_pre_cut_pool_balance_and_not_wall_time() {
    assert_eq!(
        exit_pool_entitlement(101, 200, 101, 500),
        Ok(ExitPoolEntitlement::None),
        "an exit in the opening cut earns none of that cut's income"
    );
    assert_eq!(
        exit_pool_entitlement(101, 200, 102, 500),
        Ok(ExitPoolEntitlement::Checkpoint(101)),
        "the next cut uses the finalized opening-cut balance"
    );
    assert_eq!(
        exit_pool_entitlement(101, 200, 200, 500),
        Ok(ExitPoolEntitlement::Checkpoint(199)),
        "the closing cut itself is outside the entitlement"
    );
    assert_eq!(
        exit_pool_entitlement(101, 200, 201, 5_000),
        Ok(ExitPoolEntitlement::Full),
        "a delayed payout keeps income from a pool that closed before the exit"
    );
}

#[test]
fn an_exit_checkpoint_cannot_name_the_candidate_or_a_bad_interval() {
    assert_eq!(
        exit_pool_entitlement(101, 200, 300, 300),
        Err(tenrai_traidag::StakePayoutError::CheckpointHeight)
    );
    assert_eq!(
        exit_pool_entitlement(0, 200, 1, 300),
        Err(tenrai_traidag::StakePayoutError::CheckpointHeight)
    );
}
