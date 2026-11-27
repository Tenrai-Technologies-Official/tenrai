use super::unbonding::{UnbondingError, UnbondingPolicy, UnbondingSchedule};
use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock};
use thiserror::Error;

pub const STAKE_POSITION_RECORD_VERSION: u16 = 1;
pub const STAKE_POSITION_RECORD_BYTES: usize = 238;

const POSITION_ID_BYTES: usize = 48;
const POSITION_LOCKS_BYTES: usize = SPEND_LOCK_BYTES * 2;
const POSITION_FIXED_BYTES: usize = 2 + POSITION_ID_BYTES * 2 + POSITION_LOCKS_BYTES;
const POSITION_AMOUNT_BYTES: usize = 16;
const POSITION_COUNTER_BYTES: usize = 8 + 8;
const POSITION_KIND_BYTES: usize = 1;
const POSITION_LIFECYCLE_BYTES: usize = 1 + 8 + 8 + 8;

const _: () = assert!(
    POSITION_FIXED_BYTES
        + POSITION_AMOUNT_BYTES
        + POSITION_COUNTER_BYTES
        + POSITION_KIND_BYTES
        + POSITION_LIFECYCLE_BYTES
        == STAKE_POSITION_RECORD_BYTES
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StakePositionKind {
    SelfBond = 0,
    Delegated = 1,
}

impl StakePositionKind {
    fn from_byte(value: u8) -> Result<Self, StakePositionError> {
        match value {
            0 => Ok(Self::SelfBond),
            1 => Ok(Self::Delegated),
            _ => Err(StakePositionError::Kind),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakePositionLifecycle {
    Bonded,
    ExitRequested {
        exit_request_height: u64,
    },
    Unbonding(UnbondingSchedule),
    DetachedUnbonding {
        exit_request_height: u64,
        detached_at_height: u64,
        withdrawable_after_finalized_cut: u64,
    },
}

/// One immutable principal lot. Delegation is an owner-controlled lot, not a balance transfer to a validator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakePositionRecord {
    position_id: Hash384,
    owner_lock: SpendLock,
    reward_lock: SpendLock,
    validator_id: Hash384,
    validator_generation: u64,
    principal_atoms: u128,
    position_nonce: u64,
    kind: StakePositionKind,
    lifecycle: StakePositionLifecycle,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakePositionError {
    #[error("stake position record has the wrong length")]
    WrongLength,
    #[error("stake position record has an unsupported version")]
    UnsupportedVersion,
    #[error("stake position record has an invalid lock")]
    Lock,
    #[error("stake position record has an invalid kind")]
    Kind,
    #[error("stake position record has an invalid lifecycle")]
    Lifecycle,
    #[error("stake position identifier must not be zero")]
    ZeroPositionId,
    #[error("stake position validator identifier must not be zero")]
    ZeroValidatorId,
    #[error("stake position principal must be positive")]
    ZeroPrincipal,
    #[error("stake position nonce does not match the transaction")]
    PositionNonceMismatch,
    #[error("stake position nonce overflowed")]
    PositionNonceOverflow,
    #[error("stake position is not bonded")]
    NotBonded,
    #[error("stake position is not yet withdrawable")]
    NotWithdrawable,
    #[error("stake position cannot be detached by a slash")]
    Slash,
    #[error("stake reward lock does not change")]
    UnchangedRewardLock,
    #[error(transparent)]
    Unbonding(#[from] UnbondingError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl StakePositionRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        position_id: Hash384,
        owner_lock: SpendLock,
        reward_lock: SpendLock,
        validator_id: Hash384,
        validator_generation: u64,
        principal_atoms: u128,
        position_nonce: u64,
        kind: StakePositionKind,
        lifecycle: StakePositionLifecycle,
    ) -> Result<Self, StakePositionError> {
        let record = Self {
            position_id,
            owner_lock,
            reward_lock,
            validator_id,
            validator_generation,
            principal_atoms,
            position_nonce,
            kind,
            lifecycle,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakePositionError> {
        let bytes: [u8; STAKE_POSITION_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| StakePositionError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != STAKE_POSITION_RECORD_VERSION {
            return Err(StakePositionError::UnsupportedVersion);
        }
        let position_id = decoder.hash384()?;
        let owner_lock = decode_lock(&mut decoder)?;
        let reward_lock = decode_lock(&mut decoder)?;
        let validator_id = decoder.hash384()?;
        let validator_generation = decoder.u64()?;
        let principal_atoms = decoder.u128()?;
        let position_nonce = decoder.u64()?;
        let kind = StakePositionKind::from_byte(decoder.u8()?)?;
        let lifecycle = decode_lifecycle(&mut decoder)?;
        decoder.ensure_finished()?;
        Self::new(
            position_id,
            owner_lock,
            reward_lock,
            validator_id,
            validator_generation,
            principal_atoms,
            position_nonce,
            kind,
            lifecycle,
        )
    }

    pub fn to_bytes(self) -> [u8; STAKE_POSITION_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(STAKE_POSITION_RECORD_VERSION);
        encoder.hash384(self.position_id);
        encoder.bytes(self.owner_lock.as_bytes());
        encoder.bytes(self.reward_lock.as_bytes());
        encoder.hash384(self.validator_id);
        encoder.u64(self.validator_generation);
        encoder.u128(self.principal_atoms);
        encoder.u64(self.position_nonce);
        encoder.u8(self.kind as u8);
        encode_lifecycle(self.lifecycle, &mut encoder);
        encoder
            .finish()
            .try_into()
            .expect("fixed stake position encoding length")
    }

    pub fn validate(&self) -> Result<(), StakePositionError> {
        if self.position_id == Hash384::ZERO {
            return Err(StakePositionError::ZeroPositionId);
        }
        if self.validator_id == Hash384::ZERO {
            return Err(StakePositionError::ZeroValidatorId);
        }
        if self.principal_atoms == 0 {
            return Err(StakePositionError::ZeroPrincipal);
        }
        if let StakePositionLifecycle::DetachedUnbonding {
            exit_request_height,
            detached_at_height,
            withdrawable_after_finalized_cut,
        } = self.lifecycle
            && (self.kind != StakePositionKind::Delegated
                || withdrawable_after_finalized_cut <= exit_request_height
                || detached_at_height < exit_request_height)
        {
            return Err(StakePositionError::Lifecycle);
        }
        Ok(())
    }

    pub const fn position_id(self) -> Hash384 {
        self.position_id
    }

    pub const fn owner_lock(self) -> SpendLock {
        self.owner_lock
    }

    pub const fn reward_lock(self) -> SpendLock {
        self.reward_lock
    }

    pub const fn validator_id(self) -> Hash384 {
        self.validator_id
    }

    pub const fn validator_generation(self) -> u64 {
        self.validator_generation
    }

    pub const fn principal_atoms(self) -> u128 {
        self.principal_atoms
    }

    pub const fn position_nonce(self) -> u64 {
        self.position_nonce
    }

    pub const fn kind(self) -> StakePositionKind {
        self.kind
    }

    pub const fn lifecycle(self) -> StakePositionLifecycle {
        self.lifecycle
    }

    pub const fn is_bonded_for_new_snapshot(self) -> bool {
        matches!(self.lifecycle, StakePositionLifecycle::Bonded)
    }

    pub const fn principal_is_bonded(self) -> bool {
        matches!(
            self.lifecycle,
            StakePositionLifecycle::Bonded | StakePositionLifecycle::ExitRequested { .. }
        )
    }

    pub const fn exit_request_height(self) -> Option<u64> {
        match self.lifecycle {
            StakePositionLifecycle::ExitRequested {
                exit_request_height,
            } => Some(exit_request_height),
            _ => None,
        }
    }

    /// Rewards stop at the finalized exit request.
    pub const fn reward_exit_height(self) -> Option<u64> {
        match self.lifecycle {
            StakePositionLifecycle::Bonded => None,
            StakePositionLifecycle::ExitRequested {
                exit_request_height,
            } => Some(exit_request_height),
            StakePositionLifecycle::Unbonding(schedule) => Some(schedule.exit_request_height()),
            StakePositionLifecycle::DetachedUnbonding {
                exit_request_height,
                ..
            } => Some(exit_request_height),
        }
    }

    pub const fn release_is_allowed_at(self, active_snapshot_source_height: u64) -> bool {
        match self.lifecycle {
            StakePositionLifecycle::ExitRequested {
                exit_request_height,
            } => active_snapshot_source_height >= exit_request_height,
            _ => false,
        }
    }

    pub fn request_exit(
        self,
        expected_position_nonce: u64,
        exit_request_height: u64,
    ) -> Result<Self, StakePositionError> {
        self.require_position_nonce(expected_position_nonce)?;
        if self.lifecycle != StakePositionLifecycle::Bonded {
            return Err(StakePositionError::NotBonded);
        }
        let mut next = self;
        next.position_nonce = next
            .position_nonce
            .checked_add(1)
            .ok_or(StakePositionError::PositionNonceOverflow)?;
        next.lifecycle = StakePositionLifecycle::ExitRequested {
            exit_request_height,
        };
        Ok(next)
    }

    pub fn release(
        self,
        active_snapshot_source_height: u64,
        effective_exit_height: u64,
        policy: UnbondingPolicy,
    ) -> Result<Option<Self>, StakePositionError> {
        let Some(exit_request_height) = self.exit_request_height() else {
            return Ok(None);
        };
        if active_snapshot_source_height < exit_request_height {
            return Ok(None);
        }
        let mut next = self;
        next.lifecycle = StakePositionLifecycle::Unbonding(
            policy.schedule(exit_request_height, effective_exit_height)?,
        );
        Ok(Some(next))
    }

    pub const fn is_withdrawable_at(self, finalized_cut_height: u64) -> bool {
        match self.lifecycle {
            StakePositionLifecycle::Unbonding(schedule) => {
                schedule.is_withdrawable_at(finalized_cut_height)
            }
            StakePositionLifecycle::DetachedUnbonding {
                withdrawable_after_finalized_cut,
                ..
            } => finalized_cut_height >= withdrawable_after_finalized_cut,
            StakePositionLifecycle::Bonded | StakePositionLifecycle::ExitRequested { .. } => false,
        }
    }

    /// A detached delegation remains claimable after its validator leaves the registry.
    pub fn can_outlive_validator(self) -> bool {
        self.kind == StakePositionKind::Delegated
            && matches!(
                self.lifecycle,
                StakePositionLifecycle::DetachedUnbonding { .. }
            )
    }

    pub(crate) fn detach_from_validator(
        self,
        finalized_height: u64,
    ) -> Result<Self, StakePositionError> {
        if self.kind != StakePositionKind::Delegated {
            return Err(StakePositionError::NotBonded);
        }
        let StakePositionLifecycle::Unbonding(schedule) = self.lifecycle else {
            return Err(StakePositionError::NotBonded);
        };
        if !schedule.is_withdrawable_at(finalized_height) {
            return Err(StakePositionError::NotWithdrawable);
        }
        let mut next = self;
        next.lifecycle = StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: schedule.exit_request_height(),
            detached_at_height: finalized_height,
            withdrawable_after_finalized_cut: schedule.withdrawable_after_finalized_cut(),
        };
        Ok(next)
    }

    /// Detaches a delegated position after a certified slash and preserves its withdrawal lock.
    pub(crate) fn slash_and_detach(
        self,
        slash_atoms: u128,
        finalized_height: u64,
        policy: UnbondingPolicy,
    ) -> Result<Self, StakePositionError> {
        if self.kind != StakePositionKind::Delegated || slash_atoms >= self.principal_atoms {
            return Err(StakePositionError::Slash);
        }

        let (exit_request_height, withdrawable_after_finalized_cut) = match self.lifecycle {
            StakePositionLifecycle::Bonded => {
                let schedule = policy.schedule(finalized_height, finalized_height)?;
                (
                    schedule.exit_request_height(),
                    schedule.withdrawable_after_finalized_cut(),
                )
            }
            StakePositionLifecycle::ExitRequested {
                exit_request_height,
            } => {
                let schedule = policy.schedule(exit_request_height, finalized_height)?;
                (
                    exit_request_height,
                    schedule.withdrawable_after_finalized_cut(),
                )
            }
            StakePositionLifecycle::Unbonding(schedule) => {
                let slash_schedule =
                    policy.schedule(schedule.exit_request_height(), finalized_height)?;
                (
                    schedule.exit_request_height(),
                    schedule
                        .withdrawable_after_finalized_cut()
                        .max(slash_schedule.withdrawable_after_finalized_cut()),
                )
            }
            StakePositionLifecycle::DetachedUnbonding { .. } => {
                return Err(StakePositionError::Slash);
            }
        };

        let mut next = self;
        next.principal_atoms = next
            .principal_atoms
            .checked_sub(slash_atoms)
            .ok_or(StakePositionError::Slash)?;
        next.lifecycle = StakePositionLifecycle::DetachedUnbonding {
            exit_request_height,
            detached_at_height: finalized_height,
            withdrawable_after_finalized_cut,
        };
        Ok(next)
    }

    pub fn change_reward_lock(
        self,
        expected_position_nonce: u64,
        reward_lock: SpendLock,
    ) -> Result<Self, StakePositionError> {
        self.require_position_nonce(expected_position_nonce)?;
        if matches!(
            self.lifecycle,
            StakePositionLifecycle::Unbonding(_) | StakePositionLifecycle::DetachedUnbonding { .. }
        ) {
            return Err(StakePositionError::NotBonded);
        }
        if self.reward_lock == reward_lock {
            return Err(StakePositionError::UnchangedRewardLock);
        }
        let mut next = self;
        next.position_nonce = next
            .position_nonce
            .checked_add(1)
            .ok_or(StakePositionError::PositionNonceOverflow)?;
        next.reward_lock = reward_lock;
        Ok(next)
    }

    pub fn withdrawable_principal(
        self,
        expected_position_nonce: u64,
        finalized_cut_height: u64,
    ) -> Result<u128, StakePositionError> {
        self.require_position_nonce(expected_position_nonce)?;
        if !self.is_withdrawable_at(finalized_cut_height) {
            return Err(StakePositionError::NotWithdrawable);
        }
        Ok(self.principal_atoms)
    }

    fn require_position_nonce(self, expected: u64) -> Result<(), StakePositionError> {
        if self.position_nonce != expected {
            return Err(StakePositionError::PositionNonceMismatch);
        }
        Ok(())
    }
}

fn decode_lock(decoder: &mut Decoder<'_>) -> Result<SpendLock, StakePositionError> {
    SpendLock::from_bytes(decoder.fixed()?).map_err(|_| StakePositionError::Lock)
}

fn encode_lifecycle(lifecycle: StakePositionLifecycle, encoder: &mut Encoder) {
    match lifecycle {
        StakePositionLifecycle::Bonded => {
            encoder.u8(0);
            encoder.u64(0);
            encoder.u64(0);
            encoder.u64(0);
        }
        StakePositionLifecycle::Unbonding(schedule) => {
            encoder.u8(1);
            encoder.u64(schedule.exit_request_height());
            encoder.u64(schedule.effective_exit_height());
            encoder.u64(schedule.withdrawable_after_finalized_cut());
        }
        StakePositionLifecycle::ExitRequested {
            exit_request_height,
        } => {
            encoder.u8(2);
            encoder.u64(exit_request_height);
            encoder.u64(0);
            encoder.u64(0);
        }
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height,
            detached_at_height,
            withdrawable_after_finalized_cut,
        } => {
            encoder.u8(3);
            encoder.u64(exit_request_height);
            encoder.u64(detached_at_height);
            encoder.u64(withdrawable_after_finalized_cut);
        }
    }
}

fn decode_lifecycle(
    decoder: &mut Decoder<'_>,
) -> Result<StakePositionLifecycle, StakePositionError> {
    let tag = decoder.u8()?;
    let exit_request_height = decoder.u64()?;
    let effective_exit_height = decoder.u64()?;
    let withdrawable_after_finalized_cut = decoder.u64()?;
    match tag {
        0 if exit_request_height == 0
            && effective_exit_height == 0
            && withdrawable_after_finalized_cut == 0 =>
        {
            Ok(StakePositionLifecycle::Bonded)
        }
        1 => Ok(StakePositionLifecycle::Unbonding(
            UnbondingSchedule::from_heights(
                exit_request_height,
                effective_exit_height,
                withdrawable_after_finalized_cut,
            )?,
        )),
        2 if effective_exit_height == 0 && withdrawable_after_finalized_cut == 0 => {
            Ok(StakePositionLifecycle::ExitRequested {
                exit_request_height,
            })
        }
        3 if withdrawable_after_finalized_cut > exit_request_height
            && effective_exit_height >= exit_request_height =>
        {
            Ok(StakePositionLifecycle::DetachedUnbonding {
                exit_request_height,
                detached_at_height: effective_exit_height,
                withdrawable_after_finalized_cut,
            })
        }
        _ => Err(StakePositionError::Lifecycle),
    }
}
