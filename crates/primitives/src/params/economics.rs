/// Decimal places of one TRAI.
pub const DECIMALS: u32 = 8;
/// Atoms, the smallest unit, in one TRAI.
pub const ATOMS_PER_TRAI: u64 = 10_u64.pow(DECIMALS);
const ATOMS: u128 = ATOMS_PER_TRAI as u128;

/// All TRAI that will ever exist.
pub const TOTAL_SUPPLY_ATOMS: u128 = 200_000_000 * ATOMS;
/// Paid out in the genesis allocation.
pub const DEVELOPER_ALLOCATION_ATOMS: u128 = 20_000_000 * ATOMS;
/// Paid out by emission over time.
pub const EMISSION_BUDGET_ATOMS: u128 = TOTAL_SUPPLY_ATOMS - DEVELOPER_ALLOCATION_ATOMS;

/// Each day emits 99.7 % of the day before.
pub const REDUCTION_NUMERATOR: u128 = 997;
pub const REDUCTION_DENOMINATOR: u128 = 1_000;

/// Emission split between miners and stakers, over `SHARE_DENOMINATOR`.
pub const WORK_SHARE_NUMERATOR: u128 = 1;
pub const STAKE_SHARE_NUMERATOR: u128 = 1;
pub const SHARE_DENOMINATOR: u128 = 2;

/// First-day subsidy per cut. A day pays the same on every network, so faster cuts pay less.
pub const fn initial_subsidy_atoms(cuts_per_day: u64) -> u128 {
    let released = EMISSION_BUDGET_ATOMS * (REDUCTION_DENOMINATOR - REDUCTION_NUMERATOR);
    match released.checked_div(REDUCTION_DENOMINATOR * cuts_per_day as u128) {
        Some(atoms) => atoms,
        None => 0,
    }
}
