use super::economics::ATOMS_PER_TRAI;

/// Smallest self-bond a validator registers with.
pub const MIN_VALIDATOR_SELF_BOND_ATOMS: u128 = 100_000 * ATOMS_PER_TRAI as u128;
/// Smallest delegation to a validator.
pub const MIN_DELEGATION_ATOMS: u128 = 1_000 * ATOMS_PER_TRAI as u128;

/// Days from an exit until the principal can be withdrawn.
pub const UNBONDING_DAYS: u64 = 10;
/// Epochs a rotated validator key waits before it signs.
pub const KEY_ROTATION_DELAY_EPOCHS: u64 = 2;
/// Lowest commission a validator may charge to delegated stake rewards.
pub const MIN_VALIDATOR_COMMISSION_BPS: u16 = 0;
/// Highest commission a validator may charge to delegated stake rewards.
pub const MAX_VALIDATOR_COMMISSION_BPS: u16 = 1_000;
/// Commission values are expressed in one-tenth of a percent increments.
pub const VALIDATOR_COMMISSION_STEP_BPS: u16 = 10;
/// Default commission offered when a validator does not choose another value.
pub const DEFAULT_VALIDATOR_COMMISSION_BPS: u16 = 500;
/// Epochs a commission change remains visible before it becomes effective.
pub const COMMISSION_CHANGE_DELAY_EPOCHS: u64 = 14;
/// Fraction of delegated principal burned after certified validator equivocation.
pub const DELEGATOR_EQUIVOCATION_SLASH_BPS: u16 = 1_000;

/// Returns whether a validator commission is inside the consensus range.
pub const fn valid_validator_commission_bps(commission_bps: u16) -> bool {
    matches!(
        commission_bps,
        MIN_VALIDATOR_COMMISSION_BPS..=MAX_VALIDATOR_COMMISSION_BPS
    ) && commission_bps.is_multiple_of(VALIDATOR_COMMISSION_STEP_BPS)
}

/// Validators the registry holds, active or not.
pub const MAX_VALIDATOR_RECORDS: u32 = 256;
/// Self-bonds and delegations across all validators.
pub const MAX_STAKE_POSITIONS: u32 = 65_536;
/// Nodes one epoch-state map may hold.
pub const MAX_EPOCH_STATE_NODES: u32 = 262_146;
/// Set by the ordered-index update budget, not by time: about 256 dequeues fit in one update.
pub const MAX_STAKE_RELEASES_PER_CUT: u32 = 256;
