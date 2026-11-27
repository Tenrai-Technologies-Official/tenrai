use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::params::rule_set::RuleSetParameters;
use thiserror::Error;

pub const UNBONDING_SCHEDULE_BYTES: usize = 24;

/// The number of finalized cuts that must pass before principal can be withdrawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnbondingPolicy {
    delay_finalized_cuts: u64,
    evidence_window_finalized_cuts: u64,
}

/// A withdrawal schedule anchored to the request and the effective exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnbondingSchedule {
    exit_request_height: u64,
    effective_exit_height: u64,
    withdrawable_after_finalized_cut: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum UnbondingError {
    #[error("unbonding delay must include at least one finalized cut")]
    ZeroDuration,
    #[error("evidence window must include at least one finalized cut")]
    ZeroEvidenceWindow,
    #[error("unbonding finalized-cut arithmetic overflowed")]
    FinalizedCutOverflow,
    #[error("unbonding schedule has the wrong length")]
    WrongLength,
    #[error("unbonding schedule is not canonical")]
    InvalidSchedule,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl UnbondingPolicy {
    pub fn new(
        delay_finalized_cuts: u64,
        evidence_window_finalized_cuts: u64,
    ) -> Result<Self, UnbondingError> {
        if delay_finalized_cuts == 0 {
            return Err(UnbondingError::ZeroDuration);
        }
        if evidence_window_finalized_cuts == 0 {
            return Err(UnbondingError::ZeroEvidenceWindow);
        }
        Ok(Self {
            delay_finalized_cuts,
            evidence_window_finalized_cuts,
        })
    }

    pub fn tenrai_days(daily_finalized_cuts: u64) -> Result<Self, UnbondingError> {
        Self::from_days(
            daily_finalized_cuts,
            RuleSetParameters::v1().unbonding_days(),
        )
    }

    pub fn from_days(
        daily_finalized_cuts: u64,
        unbonding_days: u64,
    ) -> Result<Self, UnbondingError> {
        let delay_finalized_cuts = daily_finalized_cuts
            .checked_mul(unbonding_days)
            .ok_or(UnbondingError::FinalizedCutOverflow)?;
        Self::new(delay_finalized_cuts, daily_finalized_cuts)
    }

    pub const fn delay_finalized_cuts(self) -> u64 {
        self.delay_finalized_cuts
    }

    pub const fn evidence_window_finalized_cuts(self) -> u64 {
        self.evidence_window_finalized_cuts
    }

    pub fn schedule(
        self,
        exit_request_height: u64,
        effective_exit_height: u64,
    ) -> Result<UnbondingSchedule, UnbondingError> {
        UnbondingSchedule::new(
            exit_request_height,
            effective_exit_height,
            self.delay_finalized_cuts,
            self.evidence_window_finalized_cuts,
        )
    }
}

impl UnbondingSchedule {
    pub fn new(
        exit_request_height: u64,
        effective_exit_height: u64,
        delay_finalized_cuts: u64,
        evidence_window_finalized_cuts: u64,
    ) -> Result<Self, UnbondingError> {
        if delay_finalized_cuts == 0 {
            return Err(UnbondingError::ZeroDuration);
        }
        if evidence_window_finalized_cuts == 0 {
            return Err(UnbondingError::ZeroEvidenceWindow);
        }
        if effective_exit_height < exit_request_height {
            return Err(UnbondingError::InvalidSchedule);
        }
        let request_delay = exit_request_height
            .checked_add(delay_finalized_cuts)
            .ok_or(UnbondingError::FinalizedCutOverflow)?;
        let exit_window = effective_exit_height
            .checked_add(evidence_window_finalized_cuts)
            .ok_or(UnbondingError::FinalizedCutOverflow)?;
        let withdrawable_after_finalized_cut = request_delay.max(exit_window);
        Ok(Self {
            exit_request_height,
            effective_exit_height,
            withdrawable_after_finalized_cut,
        })
    }

    pub fn from_heights(
        exit_request_height: u64,
        effective_exit_height: u64,
        withdrawable_after_finalized_cut: u64,
    ) -> Result<Self, UnbondingError> {
        if effective_exit_height < exit_request_height
            || withdrawable_after_finalized_cut <= effective_exit_height
        {
            return Err(UnbondingError::InvalidSchedule);
        }
        Ok(Self {
            exit_request_height,
            effective_exit_height,
            withdrawable_after_finalized_cut,
        })
    }

    pub const fn exit_request_height(self) -> u64 {
        self.exit_request_height
    }

    pub const fn effective_exit_height(self) -> u64 {
        self.effective_exit_height
    }

    pub const fn withdrawable_after_finalized_cut(self) -> u64 {
        self.withdrawable_after_finalized_cut
    }

    pub const fn is_withdrawable_at(self, finalized_cut_height: u64) -> bool {
        finalized_cut_height >= self.withdrawable_after_finalized_cut
    }

    pub fn to_bytes(self) -> [u8; UNBONDING_SCHEDULE_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u64(self.exit_request_height);
        encoder.u64(self.effective_exit_height);
        encoder.u64(self.withdrawable_after_finalized_cut);
        encoder
            .finish()
            .try_into()
            .expect("fixed unbonding schedule encoding length")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, UnbondingError> {
        let bytes: [u8; UNBONDING_SCHEDULE_BYTES] =
            bytes.try_into().map_err(|_| UnbondingError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        let schedule = Self::from_heights(decoder.u64()?, decoder.u64()?, decoder.u64()?)?;
        decoder.ensure_finished()?;
        Ok(schedule)
    }
}
