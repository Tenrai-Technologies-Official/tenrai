use super::*;
use crate::EmissionPolicy;
use crate::state::{CutStateReceipt, PaymentFee, PaymentReceipt, TransparentWorkReceipt};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn accounting() -> EmissionAccounting {
    EmissionAccounting::new(EmissionPolicy::tenrai_release().unwrap(), hash(1)).unwrap()
}

fn work(block: u8, fees: &[u128]) -> TransparentWorkReceipt {
    TransparentWorkReceipt::for_test(
        hash(block),
        fees.iter()
            .enumerate()
            .map(|(index, atoms)| {
                let transaction = hash(block.wrapping_add(index as u8).wrapping_add(50));
                if *atoms == 0 {
                    CutStateReceipt::Payment(PaymentReceipt::no_effect_for_test(transaction))
                } else {
                    CutStateReceipt::Payment(PaymentReceipt::applied_for_test(
                        transaction,
                        PaymentFee::for_test(*atoms),
                    ))
                }
            })
            .collect(),
    )
}

#[test]
fn a_fee_is_split_in_half_between_work_and_stake() {
    let mut accounting = accounting();
    let settlement = settle_fees(&mut accounting, &[work(1, &[100])]).unwrap();
    assert_eq!(settlement.work_claim(hash(1)), 50);
    assert_eq!(settlement.stake_atoms, 50);
    assert_eq!(settlement.total_atoms, 100);
}

#[test]
fn an_odd_unit_rides_the_fee_carry_into_the_next_transaction() {
    let mut accounting = accounting();
    // Two single-atom fees: the first rounds down, the second collects the carry.
    let settlement = settle_fees(&mut accounting, &[work(1, &[1, 1])]).unwrap();
    assert_eq!(settlement.total_atoms, 2);
    assert_eq!(
        settlement.work_claim(hash(1)) + settlement.stake_atoms,
        2,
        "no base unit is lost to rounding"
    );
    assert_eq!(settlement.work_claim(hash(1)), 1);
    assert_eq!(settlement.stake_atoms, 1);
}

#[test]
fn the_carry_survives_across_cuts() {
    let mut accounting = accounting();
    let first = settle_fees(&mut accounting, &[work(1, &[1])]).unwrap();
    assert_eq!(first.work_claim(hash(1)), 0);
    assert_eq!(first.stake_atoms, 1);

    // A second cut continues from the committed residue, not from zero.
    let second = settle_fees(&mut accounting, &[work(2, &[1])]).unwrap();
    assert_eq!(second.work_claim(hash(2)), 1);
    assert_eq!(second.stake_atoms, 0);
}

#[test]
fn a_fee_is_attributed_to_the_block_that_executed_it() {
    let mut accounting = accounting();
    let settlement = settle_fees(&mut accounting, &[work(1, &[100]), work(2, &[200])]).unwrap();
    assert_eq!(settlement.work_claim(hash(1)), 50);
    assert_eq!(settlement.work_claim(hash(2)), 100);
    assert_eq!(settlement.stake_atoms, 150);
    assert_eq!(
        settlement.work_claim(hash(3)),
        0,
        "an absent block owes nothing"
    );
}

#[test]
fn a_no_effect_occurrence_creates_no_fee_liability() {
    let mut accounting = accounting();
    let settlement = settle_fees(&mut accounting, &[work(1, &[0, 0, 100])]).unwrap();
    assert_eq!(settlement.total_atoms, 100, "only the effective one pays");
    assert_eq!(settlement.work_claim(hash(1)), 50);
    assert_eq!(settlement.stake_atoms, 50);
}

#[test]
fn fees_never_increase_minted_supply() {
    let mut accounting = accounting();
    let before = accounting.minted_atoms();
    settle_fees(&mut accounting, &[work(1, &[1_000]), work(2, &[7])]).unwrap();
    assert_eq!(
        accounting.minted_atoms(),
        before,
        "fees move existing coins only"
    );
}

#[test]
fn every_fee_atom_lands_in_exactly_one_reserve() {
    let mut accounting = accounting();
    let settlement = settle_fees(
        &mut accounting,
        &[work(1, &[7, 13]), work(2, &[1]), work(3, &[999])],
    )
    .unwrap();
    let claimed: u128 = settlement.work_claims.values().sum();
    assert_eq!(
        claimed + settlement.stake_atoms + accounting.fee_split_residue() / 10_000,
        settlement.total_atoms,
        "the split is exact once the residue is accounted"
    );
    assert_eq!(
        accounting.work_reserve_atoms() + accounting.stake_reserve_atoms(),
        settlement.total_atoms,
        "both reserves together hold every fee atom"
    );
}

#[test]
fn the_same_receipts_always_produce_the_same_split() {
    let receipts = [work(1, &[7, 13]), work(2, &[1]), work(3, &[999])];
    let mut first = accounting();
    let mut second = accounting();
    assert_eq!(
        settle_fees(&mut first, &receipts).unwrap(),
        settle_fees(&mut second, &receipts).unwrap(),
        "two nodes with the same receipts reach the same split"
    );
    assert_eq!(first.fee_split_residue(), second.fee_split_residue());
}
