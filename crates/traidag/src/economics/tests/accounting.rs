use super::accounting::{WorkBudget, minted_offset};
use super::{
    EmissionAccounting, EmissionAccountingError, EmissionAccountingRecord,
    EmissionAccountingRecordError, EmissionPolicy, EmissionPolicyConfig, EmissionState,
    ValueDomain,
};
use tenrai_primitives::Hash384;

const CHAIN_ID: Hash384 = Hash384([1; 48]);

fn policy() -> EmissionPolicy {
    EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 1_000,
        developer_allocation_atoms: 100,
        emission_budget_atoms: 900,
        initial_subsidy_atoms: 90,
        reduction_interval_heights: 1,
        reduction_numerator: 9,
        reduction_denominator: 10,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap()
}

fn successor(state: &EmissionState) -> (EmissionState, super::EmissionStateRecord) {
    let (next, _) = state.transition().unwrap();
    let record = next.record();
    (next, record)
}

#[test]
fn accounting_starts_at_the_developer_allocation_and_round_trips() {
    let policy = policy();
    let accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let record = accounting.record();

    assert_eq!(accounting.minted_atoms(), 100);
    assert_eq!(accounting.last_applied_schedule_height(), 0);
    assert_eq!(record.as_bytes().len(), 170);
    assert_eq!(record.accounting(policy, CHAIN_ID), Ok(accounting));
    assert_eq!(
        record.accounting(policy, Hash384([2; 48])),
        Err(EmissionAccountingRecordError::Accounting(
            EmissionAccountingError::ManifestMismatch
        ))
    );
    assert_eq!(
        EmissionAccountingRecord::from_bytes(&record.as_bytes()[..169]),
        Err(EmissionAccountingRecordError::WrongLength)
    );
    let mut unsupported_version = *record.as_bytes();
    unsupported_version[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        EmissionAccountingRecord::from_bytes(&unsupported_version),
        Err(EmissionAccountingRecordError::UnsupportedVersion)
    );
    assert_ne!(
        record.commitment(),
        EmissionAccounting::new(policy, Hash384([2; 48]))
            .unwrap()
            .record()
            .commitment()
    );
}

#[test]
fn schedule_step_mints_only_stake_and_rejects_reuse_or_wrong_successors() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (first, first_record) = successor(&initial);
    let (_, reward) = initial.transition().unwrap();

    assert_eq!(
        accounting.apply_schedule_successor(&initial, first_record),
        Ok(reward)
    );
    assert_eq!(
        accounting.minted_atoms(),
        100 + reward.scheduled_stake_atoms
    );
    assert_eq!(
        accounting.stake_reserve_atoms(),
        reward.scheduled_stake_atoms
    );
    assert_eq!(
        accounting.outstanding_scheduled_work_atoms(),
        reward.scheduled_work_atoms
    );
    let before = accounting.record();
    assert_eq!(
        accounting.apply_schedule_successor(&initial, first_record),
        Err(EmissionAccountingError::ScheduleHeight)
    );
    assert_eq!(accounting.record(), before);

    let (_, second_record) = successor(&first);
    assert!(matches!(
        EmissionAccounting::new(policy, CHAIN_ID)
            .unwrap()
            .apply_schedule_successor(&initial, second_record),
        Err(EmissionAccountingError::Schedule(_))
    ));
}

#[test]
fn empty_work_budget_carries_forward_to_the_next_nonempty_budget() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (first, first_record) = successor(&initial);
    let first_reward = accounting
        .apply_schedule_successor(&initial, first_record)
        .unwrap();
    let first_budget =
        WorkBudget::new(Hash384([2; 48]), first_reward.scheduled_work_atoms).unwrap();
    let first_closure = accounting.close_work_budget(first_budget, false).unwrap();

    assert_eq!(first_closure.budget_id(), first_budget.id());
    assert_eq!(first_closure.work_reserve_credit_atoms(), 0);
    assert_eq!(
        accounting.unminted_work_carry_atoms(),
        first_reward.scheduled_work_atoms
    );
    assert_eq!(accounting.outstanding_scheduled_work_atoms(), 0);

    let (second, second_record) = successor(&first);
    let second_reward = accounting
        .apply_schedule_successor(&first, second_record)
        .unwrap();
    let second_budget =
        WorkBudget::new(Hash384([3; 48]), second_reward.scheduled_work_atoms).unwrap();
    let second_closure = accounting.close_work_budget(second_budget, true).unwrap();
    let expected_work = first_reward
        .scheduled_work_atoms
        .checked_add(second_reward.scheduled_work_atoms)
        .unwrap();

    assert_eq!(second.height(), 2);
    assert_eq!(
        second_closure.scheduled_atoms(),
        second_reward.scheduled_work_atoms
    );
    assert_eq!(second_closure.work_reserve_credit_atoms(), expected_work);
    assert_eq!(accounting.work_reserve_atoms(), expected_work);
    assert_eq!(accounting.unminted_work_carry_atoms(), 0);
    assert_eq!(accounting.outstanding_scheduled_work_atoms(), 0);
    assert_eq!(
        accounting.minted_atoms(),
        100 + first_reward.scheduled_stake_atoms
            + second_reward.scheduled_stake_atoms
            + expected_work
    );
}

#[test]
fn odd_fees_preserve_value_and_do_not_mint_supply() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();

    let first = accounting.credit_transaction_fees(1).unwrap();
    let second = accounting.credit_transaction_fees(1).unwrap();

    assert_eq!(first.work_atoms(), 0);
    assert_eq!(first.stake_atoms(), 1);
    assert_eq!(second.work_atoms(), 1);
    assert_eq!(second.stake_atoms(), 0);
    assert_eq!(accounting.fee_split_residue(), 0);
    assert_eq!(accounting.minted_atoms(), 100);
    assert_eq!(accounting.work_reserve_atoms(), 1);
    assert_eq!(accounting.stake_reserve_atoms(), 1);
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(98, 0, 0, 0)),
        Ok(())
    );
}

#[test]
fn conservation_and_boundaries_are_checked_with_exact_arithmetic() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();

    assert_eq!(
        accounting.debit_work_reserve(1),
        Err(EmissionAccountingError::WorkReserveInsufficient)
    );
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(100, 0, 0, 0)),
        Ok(())
    );
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(99, 0, 0, 0)),
        Err(EmissionAccountingError::ValueDomainMismatch)
    );
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(u128::MAX, 1, 0, 0)),
        Err(EmissionAccountingError::ValueDomainOverflow)
    );

    let mut bytes = *accounting.record().as_bytes();
    bytes[minted_offset()..minted_offset() + 16].copy_from_slice(&u128::MAX.to_be_bytes());
    let record = EmissionAccountingRecord::from_bytes(&bytes).unwrap();
    assert_eq!(
        record.accounting(policy, CHAIN_ID),
        Err(EmissionAccountingRecordError::Accounting(
            EmissionAccountingError::SupplyCap
        ))
    );
}

#[test]
fn private_note_value_is_part_of_the_issued_value_equation() {
    let accounting = EmissionAccounting::new(policy(), CHAIN_ID).unwrap();
    let values = ValueDomain::new(90, 10, 0, 0);

    assert_eq!(values.confidential_atoms(), 10);
    assert_eq!(accounting.validate_value_domain(values), Ok(()));
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(90, 0, 0, 0)),
        Err(EmissionAccountingError::ValueDomainMismatch)
    );
}

#[test]
fn outputs_paid_to_the_burn_lock_leave_the_supply() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();

    accounting.burn_outputs(17).unwrap();
    accounting.burn_slashed_principal(5).unwrap();

    assert_eq!(accounting.minted_atoms(), 100);
    assert_eq!(accounting.burned_atoms(), 22);
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(78, 0, 0, 0)),
        Ok(())
    );
}

#[test]
fn certified_slash_burns_only_the_removed_stake_principal() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();

    accounting.burn_slashed_principal(17).unwrap();

    assert_eq!(accounting.minted_atoms(), 100);
    assert_eq!(accounting.burned_atoms(), 17);
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(83, 0, 0, 0)),
        Ok(())
    );
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(100, 0, 0, 0)),
        Err(EmissionAccountingError::ValueDomainMismatch)
    );
}

#[test]
fn work_budget_cannot_exceed_the_scheduled_total() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (_, successor) = successor(&initial);
    let reward = accounting
        .apply_schedule_successor(&initial, successor)
        .unwrap();
    let before = accounting.record();
    let oversized = WorkBudget::new(
        Hash384([4; 48]),
        reward.scheduled_work_atoms.checked_add(1).unwrap(),
    )
    .unwrap();

    assert_eq!(
        accounting.close_work_budget(oversized, true),
        Err(EmissionAccountingError::WorkBudgetExceeded)
    );
    assert_eq!(accounting.record(), before);
}

#[test]
fn zero_work_subsidies_keep_budget_closure_and_fee_accounting_live() {
    let policy = EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 3,
        developer_allocation_atoms: 1,
        emission_budget_atoms: 2,
        initial_subsidy_atoms: 1,
        reduction_interval_heights: 1,
        reduction_numerator: 1,
        reduction_denominator: 2,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (first, first_record) = successor(&initial);
    let first_reward = accounting
        .apply_schedule_successor(&initial, first_record)
        .unwrap();
    let first_budget =
        WorkBudget::new(Hash384([5; 48]), first_reward.scheduled_work_atoms).unwrap();

    assert_eq!(first_reward.scheduled_work_atoms, 0);
    assert_eq!(
        accounting
            .close_work_budget(first_budget, true)
            .unwrap()
            .work_reserve_credit_atoms(),
        0
    );
    assert_eq!(
        accounting.credit_transaction_fees(1).unwrap().stake_atoms(),
        1
    );
    assert_eq!(accounting.minted_atoms(), 2);
    assert_eq!(accounting.stake_reserve_atoms(), 2);
    assert_eq!(
        accounting.validate_value_domain(ValueDomain::new(0, 0, 0, 0)),
        Ok(())
    );

    let (_, second_record) = successor(&first);
    let second_reward = accounting
        .apply_schedule_successor(&first, second_record)
        .unwrap();
    let second_budget =
        WorkBudget::new(Hash384([6; 48]), second_reward.scheduled_work_atoms).unwrap();

    assert_eq!(second_reward.scheduled_atoms, 0);
    assert_eq!(
        accounting
            .close_work_budget(second_budget, false)
            .unwrap()
            .work_reserve_credit_atoms(),
        0
    );
}

#[test]
fn stake_reserve_payout_is_exact_and_cannot_overdraw() {
    let policy = policy();
    let mut accounting = EmissionAccounting::new(policy, CHAIN_ID).unwrap();
    let initial = EmissionState::new(policy).unwrap();
    let (_, successor) = successor(&initial);
    let reward = accounting
        .apply_schedule_successor(&initial, successor)
        .unwrap();

    accounting
        .debit_stake_reserve(reward.scheduled_stake_atoms)
        .unwrap();
    assert_eq!(accounting.stake_reserve_atoms(), 0);
    assert_eq!(
        accounting.debit_stake_reserve(1),
        Err(EmissionAccountingError::StakeReserveInsufficient)
    );
}

fn interval_policy() -> EmissionPolicy {
    EmissionPolicy::new(EmissionPolicyConfig {
        total_supply_atoms: 100_000,
        developer_allocation_atoms: 10_000,
        emission_budget_atoms: 90_000,
        initial_subsidy_atoms: 2_250,
        reduction_interval_heights: 4,
        reduction_numerator: 9,
        reduction_denominator: 10,
        work_share_numerator: 1,
        stake_share_numerator: 1,
        share_denominator: 2,
    })
    .unwrap()
}

struct Ledger {
    state: EmissionState,
    accounting: EmissionAccounting,
    utxo_atoms: u128,
}

impl Ledger {
    fn new(policy: EmissionPolicy) -> Self {
        Self {
            state: EmissionState::new(policy).unwrap(),
            accounting: EmissionAccounting::new(policy, CHAIN_ID).unwrap(),
            utxo_atoms: policy.developer_allocation_atoms(),
        }
    }

    fn values(&self) -> ValueDomain {
        ValueDomain::new(self.utxo_atoms, 0, 0, 0)
    }

    fn advance_cut(&mut self) -> u128 {
        let before = self.accounting.minted_atoms();
        let (next, record) = successor(&self.state);
        let reward = self
            .accounting
            .apply_schedule_successor(&self.state, record)
            .unwrap();
        self.state = next;
        let minted = self.accounting.minted_atoms() - before;

        assert_eq!(
            minted, reward.scheduled_stake_atoms,
            "minted delta at height {} is not the authorised subsidy",
            reward.height
        );
        self.accounting.validate().unwrap();
        self.accounting
            .validate_value_domain(self.values())
            .unwrap();
        minted
    }
}

#[test]
fn a_schedule_step_cannot_be_applied_twice_at_the_same_height() {
    let policy = interval_policy();
    let mut ledger = Ledger::new(policy);
    let replayed_state = ledger.state.clone();
    let (_, replayed_record) = successor(&replayed_state);

    ledger.advance_cut();
    let minted_after_one_step = ledger.accounting.minted_atoms();
    let record_after_one_step = ledger.accounting.record();

    assert_eq!(
        ledger
            .accounting
            .apply_schedule_successor(&replayed_state, replayed_record),
        Err(EmissionAccountingError::ScheduleHeight)
    );
    assert_eq!(ledger.accounting.minted_atoms(), minted_after_one_step);
    assert_eq!(
        ledger.accounting.record().as_bytes(),
        record_after_one_step.as_bytes()
    );
}

#[test]
fn crossing_interval_boundaries_mints_exactly_the_authorised_subsidy() {
    let policy = interval_policy();
    let cuts = policy.reduction_interval_heights() * 3 + 1;

    let mut ledger = Ledger::new(policy);
    let mut minted = Vec::new();
    for _ in 0..cuts {
        minted.push(ledger.advance_cut());
    }

    assert!(
        minted.iter().any(|atoms| *atoms > 0),
        "the scenario must actually mint something"
    );
    assert_eq!(
        ledger.accounting.minted_atoms(),
        policy.developer_allocation_atoms() + minted.iter().sum::<u128>()
    );
    assert_eq!(
        ledger.accounting.stake_reserve_atoms(),
        minted.iter().sum::<u128>()
    );

    let mut replayed = Ledger::new(policy);
    let replayed_mints: Vec<_> = (0..cuts).map(|_| replayed.advance_cut()).collect();
    assert_eq!(minted, replayed_mints);
    assert_eq!(
        ledger.accounting.record().as_bytes(),
        replayed.accounting.record().as_bytes()
    );
}
