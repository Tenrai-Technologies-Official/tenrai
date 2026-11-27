use super::*;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{StakePositionLifecycle, UnbondingSchedule};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn position(
    marker: u8,
    owner: u8,
    principal: u128,
    kind: StakePositionKind,
    lifecycle: StakePositionLifecycle,
) -> StakePositionRecord {
    StakePositionRecord::new(
        Hash384([marker; 48]),
        lock(owner),
        lock(owner.wrapping_add(100)),
        Hash384([0x55; 48]),
        0,
        principal,
        0,
        kind,
        lifecycle,
    )
    .unwrap()
}

#[test]
fn totals_count_bonded_principal_and_distinct_owners() {
    let bonded = StakePositionLifecycle::Bonded;
    let records = [
        position(1, 1, 1_000, StakePositionKind::SelfBond, bonded),
        position(2, 2, 300, StakePositionKind::Delegated, bonded),
        position(3, 2, 200, StakePositionKind::Delegated, bonded),
        position(
            4,
            3,
            50,
            StakePositionKind::Delegated,
            StakePositionLifecycle::ExitRequested {
                exit_request_height: 9,
            },
        ),
        position(
            5,
            4,
            70,
            StakePositionKind::Delegated,
            StakePositionLifecycle::Unbonding(UnbondingSchedule::from_heights(9, 20, 40).unwrap()),
        ),
    ];
    assert_eq!(
        stake_totals(&records),
        StakeTotals {
            self_bonded: 1_000,
            delegated: 550,
            stakers: 3,
        }
    );
    assert_eq!(stake_totals(&[]), StakeTotals::default());
}
