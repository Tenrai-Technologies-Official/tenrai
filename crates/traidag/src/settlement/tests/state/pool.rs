use super::*;

#[test]
fn stale_settlement_writes_do_not_mutate_memory() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let update = state.schedule_anchor(&store, anchor(0), 1).unwrap();
    let next = apply(state.clone(), &mut store, &update);
    let before = store.clone();

    assert_eq!(
        next.apply_to_memory_store(&mut store, &update),
        Err(SettlementError::StaleUpdate)
    );
    assert_eq!(store, before);
}

fn pool_source_state_root() -> Hash384 {
    Hash384([9; 48])
}

pub(super) fn slash_forfeiture(validator: u8, retire_height: u64) -> SlashForfeitureRecord {
    SlashForfeitureRecord::new(
        Hash384([validator; 48]),
        Hash384([validator.wrapping_add(20); 48]),
        Hash384([validator.wrapping_add(40); 48]),
        7,
        10,
        retire_height,
        Hash384([validator.wrapping_add(80); 48]),
        2,
        500,
    )
    .unwrap()
}

#[test]
fn slash_forfeitures_are_rooted_and_retired_in_due_order() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let second = slash_forfeiture(2, 12);
    let first = slash_forfeiture(1, 12);
    let later = slash_forfeiture(3, 14);

    for record in [second, first, later] {
        let update = state.record_slash_forfeiture(&store, record).unwrap();
        state = apply(state, &mut store, &update);
    }
    assert_eq!(state.slash_forfeiture_count(), 3);
    assert_eq!(
        state.slash_forfeiture(&store, first.validator_id()),
        Ok(Some(first))
    );
    assert_eq!(
        state.record_slash_forfeiture(&store, first),
        Err(SettlementError::DuplicateSlashForfeiture)
    );
    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );

    let waiting = state.retire_due_slash_forfeitures(&store, 11, 2).unwrap();
    assert!(waiting.records().is_empty());
    assert!(waiting.update().is_none());

    let due = state.retire_due_slash_forfeitures(&store, 12, 2).unwrap();
    assert_eq!(due.records(), &[first, second]);
    state = apply(state, &mut store, due.update().unwrap());
    assert_eq!(state.slash_forfeiture_count(), 1);
    assert_eq!(
        state.slash_forfeiture(&store, first.validator_id()),
        Ok(None)
    );
    assert_eq!(
        state.slash_forfeiture(&store, later.validator_id()),
        Ok(Some(later))
    );

    let due = state.retire_due_slash_forfeitures(&store, 14, 1).unwrap();
    assert_eq!(due.records(), &[later]);
    state = apply(state, &mut store, due.update().unwrap());
    assert_eq!(state.slash_forfeiture_count(), 0);
    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );
}

#[test]
fn slash_forfeiture_retirement_limit_is_fixed() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let store = SettlementMemoryNodeStore::default();
    assert_eq!(
        state.retire_due_slash_forfeitures(&store, 1, 0),
        Err(SettlementError::SlashForfeitureRetirementLimit)
    );
    assert_eq!(
        state
            .retire_due_slash_forfeitures(&store, 1, MAX_SLASH_FORFEITURE_RETIREMENTS_PER_CUT + 1,),
        Err(SettlementError::SlashForfeitureRetirementLimit)
    );
}

#[test]
fn slash_forfeiture_capacity_is_rejected_before_state_use() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let record = state.record();
    let over_capacity = SettlementStateRecord::new(
        record.limits_id(),
        record.anchor_map_root(),
        record.ready_queue_root(),
        record.stake_pool_map_root(),
        record.slash_forfeiture_map_root(),
        record.slash_forfeiture_expiry_root(),
        record.next_anchor_to_schedule(),
        record.next_anchor_to_close(),
        record.next_interval_to_close(),
        record.next_closed_bucket_index(),
        record.ready_payment_count(),
        record.open_stake_pool_count(),
        MAX_ACTIVE_SLASH_FORFEITURES + 1,
    )
    .unwrap();
    assert_eq!(
        SettlementState::from_record(limits(), over_capacity),
        Err(SettlementError::SlashForfeitureCapacity)
    );
}

/// One interval: income accrues, it freezes, a cursor pays it out, the pool goes.
#[test]
fn a_stake_pool_accrues_freezes_and_pays_out_exactly() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    assert_eq!(state.record().open_stake_pool_count(), 0);
    assert_eq!(state.stake_pool(&store, 0).unwrap(), None);

    for atoms in [40_u128, 60] {
        let update = state
            .credit_stake_income(&store, 0, pool_source_state_root(), 8, atoms)
            .unwrap();
        state = state.apply_to_memory_store(&mut store, &update).unwrap();
    }
    let pool = state.stake_pool(&store, 0).unwrap().unwrap();
    assert_eq!(pool.accrued_atoms(), 100);
    assert!(pool.is_open());
    assert_eq!(state.record().open_stake_pool_count(), 1);
    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );

    let update = state.close_accounting_pool(&store, 0, 10, 3).unwrap();
    state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let frozen = state.stake_pool(&store, 0).unwrap().unwrap();
    assert!(!frozen.is_open());
    assert_eq!(frozen.total_weight(), 10);
    assert_eq!(state.record().next_interval_to_close(), 1);
    assert!(
        state
            .validate_records(
                &store,
                ValidationLimits { max_nodes: 1_024 },
                OrderedIndexValidationLimits { max_nodes: 1_024 },
            )
            .is_ok()
    );

    let update = state.advance_stake_pool(&store, 0, 70, 2, false).unwrap();
    state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let paying = state.stake_pool(&store, 0).unwrap().unwrap();
    assert_eq!(paying.outstanding_atoms(), 30);
    assert_eq!(paying.cursor(), 2);

    let update = state.advance_stake_pool(&store, 0, 30, 1, true).unwrap();
    state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(
        state.stake_pool(&store, 0).unwrap(),
        None,
        "settled pools go"
    );
    assert_eq!(state.record().open_stake_pool_count(), 0);
}

#[test]
fn income_for_a_second_source_state_in_one_interval_is_refused() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 10)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state
            .credit_stake_income(&store, 0, Hash384([1; 48]), 8, 10)
            .unwrap_err(),
        SettlementError::StakePoolSource
    );
}

#[test]
fn intervals_close_in_order_and_an_open_pool_cannot_pay() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 10)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    assert_eq!(
        state.close_accounting_pool(&store, 1, 5, 1).unwrap_err(),
        SettlementError::StakePoolCloseOrder
    );
    assert_eq!(
        state
            .advance_stake_pool(&store, 0, 1, 1, false)
            .unwrap_err(),
        SettlementError::StakePoolStillOpen
    );
}

#[test]
fn a_pool_is_only_removed_once_it_is_fully_paid() {
    let state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 100)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.close_accounting_pool(&store, 0, 10, 2).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let before_state = state.clone();
    let before_store = store.clone();
    assert_eq!(
        state
            .advance_stake_pool(&store, 0, 40, 1, true)
            .unwrap_err(),
        SettlementError::StakePoolNotSettled
    );
    assert_eq!(state, before_state);
    assert_eq!(store, before_store);
}

#[test]
fn an_exit_forfeit_is_carried_once_into_the_next_pool() {
    let mut store = SettlementMemoryNodeStore::default();
    let state = SettlementState::empty(limits(), 0).unwrap();
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 100)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.close_accounting_pool(&store, 0, 10, 2).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let update = state.advance_stake_pool(&store, 0, 60, 1, false).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.advance_stake_pool(&store, 0, 10, 1, true).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(state.record().stake_carry_atoms(), 30);

    let record = crate::SettlementStateRecord::from_bytes(&state.record().to_bytes()).unwrap();
    let state = SettlementState::from_record(limits(), record).unwrap();
    assert_eq!(state.record().stake_carry_atoms(), 30);

    let update = state
        .credit_stake_income(&store, 1, pool_source_state_root(), 8, 20)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let pool = state.stake_pool(&store, 1).unwrap().unwrap();
    assert_eq!(pool.accrued_atoms(), 50);
    assert_eq!(state.record().stake_carry_atoms(), 0);

    let update = state
        .credit_stake_income(&store, 1, pool_source_state_root(), 8, 20)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(
        state
            .stake_pool(&store, 1)
            .unwrap()
            .unwrap()
            .accrued_atoms(),
        70,
        "the carry enters one successor pool exactly once"
    );
}

#[test]
fn a_zero_income_pool_advances_the_close_cursor_without_a_payout_backlog() {
    let mut store = SettlementMemoryNodeStore::default();
    let state = SettlementState::empty(limits(), 0).unwrap();
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 0)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.close_accounting_pool(&store, 0, 10, 3).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let pool = state.stake_pool(&store, 0).unwrap().unwrap();
    assert!(!pool.is_open());
    assert_eq!(pool.accrued_atoms(), 0);

    let update = state.advance_stake_pool(&store, 0, 0, 3, true).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert!(state.stake_pool(&store, 0).unwrap().is_none());
    assert_eq!(state.record().next_interval_to_close(), 1);
    assert_eq!(state.record().open_stake_pool_count(), 0);
}

#[test]
fn a_startup_interval_without_stakers_carries_nonzero_income_forward() {
    let mut store = SettlementMemoryNodeStore::default();
    let state = SettlementState::empty(limits(), 0).unwrap();

    // The first interval can mint its stake share before anyone has bonded.
    let update = state
        .credit_stake_income(&store, 0, pool_source_state_root(), 8, 100)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.close_accounting_pool(&store, 0, 0, 0).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let empty = state.stake_pool(&store, 0).unwrap().unwrap();
    assert!(!empty.is_open());
    assert_eq!(empty.total_weight(), 0);
    assert_eq!(empty.position_count(), 0);

    let update = state.advance_stake_pool(&store, 0, 0, 0, true).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(state.stake_pool(&store, 0).unwrap(), None);
    assert_eq!(state.record().stake_carry_atoms(), 100);

    // A later eligible source state receives the deferred reserve exactly once.
    let update = state
        .credit_stake_income(&store, 1, Hash384([8; 48]), 16, 20)
        .unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let next = state.stake_pool(&store, 1).unwrap().unwrap();
    assert_eq!(next.accrued_atoms(), 120);
    assert_eq!(state.record().stake_carry_atoms(), 0);

    let update = state.close_accounting_pool(&store, 1, 10, 1).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let update = state.advance_stake_pool(&store, 1, 120, 1, true).unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(state.record().stake_carry_atoms(), 0);
    assert_eq!(state.stake_pool(&store, 1).unwrap(), None);
}
