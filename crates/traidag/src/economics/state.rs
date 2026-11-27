use super::{EmissionError, EmissionPolicy};
use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const EMISSION_STATE_DOMAIN: &[u8] = b"TRAI_EMISSION_STATE_V1";
pub const EMISSION_STATE_RECORD_VERSION: u16 = 1;
pub const EMISSION_STATE_RECORD_BYTES: usize = 106;

/// Schedule accounting after a finalized cut; settlement commits ledger effects separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmissionStateRecord {
    bytes: [u8; EMISSION_STATE_RECORD_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EmissionStateRecordError {
    #[error("emission-state record has the wrong length")]
    WrongLength,
    #[error("emission-state record has an unsupported version")]
    UnsupportedVersion,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error("emission-state record is inconsistent with the active policy")]
    State(#[from] EmissionError),
    #[error("emission-state record has another finalized height")]
    Height,
    #[error("emission-state record is not the canonical successor")]
    Successor,
}

/// Subsidy schedule for a finalized cut; settlement creates the ledger effects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutReward {
    pub height: u64,
    pub interval: u64,
    pub scheduled_atoms: u128,
    pub scheduled_work_atoms: u128,
    pub scheduled_stake_atoms: u128,
}

/// Subsidy schedule state; not minted supply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmissionState {
    policy: EmissionPolicy,
    height: u64,
    interval: u64,
    cuts_remaining: u64,
    interval_scheduled_atoms_remaining: u128,
    unscheduled_atoms: u128,
    scheduled_atoms: u128,
    release_carry: u128,
    split_carry: u128,
}

impl EmissionState {
    pub fn new(policy: EmissionPolicy) -> Result<Self, EmissionError> {
        let (interval_scheduled_atoms_remaining, release_carry) =
            policy.release_amount(policy.emission_budget_atoms(), 0)?;
        let expected = policy
            .initial_subsidy_atoms()
            .checked_mul(u128::from(policy.reduction_interval_heights()))
            .ok_or(EmissionError::Overflow)?;
        if interval_scheduled_atoms_remaining != expected {
            return Err(EmissionError::StateInvariant);
        }
        let state = Self {
            policy,
            height: 0,
            interval: 0,
            cuts_remaining: policy
                .days()
                .interval_end(0)
                .ok_or(EmissionError::HeightOverflow)?,
            interval_scheduled_atoms_remaining,
            unscheduled_atoms: policy.emission_budget_atoms(),
            scheduled_atoms: 0,
            release_carry,
            split_carry: 0,
        };
        state.validate()?;
        Ok(state)
    }

    pub const fn policy(&self) -> EmissionPolicy {
        self.policy
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn interval(&self) -> u64 {
        self.interval
    }

    /// Amount selected by the deterministic schedule, not an issued balance.
    pub const fn scheduled_atoms(&self) -> u128 {
        self.scheduled_atoms
    }

    /// Budget not yet selected by the deterministic schedule.
    pub const fn unscheduled_atoms(&self) -> u128 {
        self.unscheduled_atoms
    }

    /// Cuts left at the current subsidy before the next reduction.
    pub const fn cuts_remaining_in_interval(&self) -> u64 {
        self.cuts_remaining
    }

    pub const fn interval_atoms_remaining(&self) -> u128 {
        self.interval_scheduled_atoms_remaining
    }

    /// Atoms the next reduction interval will release, derived without advancing the state.
    pub fn next_interval_release(&self) -> Result<u128, EmissionError> {
        let unscheduled = self
            .unscheduled_atoms
            .checked_sub(self.interval_scheduled_atoms_remaining)
            .ok_or(EmissionError::StateInvariant)?;
        if unscheduled == 0 {
            return Ok(0);
        }
        Ok(self
            .policy
            .release_amount(unscheduled, self.release_carry)?
            .0)
    }

    /// Schedules the next cut subsidy. Settlement is performed separately.
    pub fn next_cut_reward(&mut self) -> Result<CutReward, EmissionError> {
        self.validate()?;
        if self.cuts_remaining == 0 {
            self.begin_interval()?;
        }

        let scheduled_atoms = self.scheduled_cut_subsidy()?;
        let (scheduled_work_atoms, scheduled_stake_atoms, split_carry) = self
            .policy
            .split_reward(scheduled_atoms, self.split_carry)?;
        let height = self
            .height
            .checked_add(1)
            .ok_or(EmissionError::HeightOverflow)?;
        let unscheduled_atoms = self
            .unscheduled_atoms
            .checked_sub(scheduled_atoms)
            .ok_or(EmissionError::StateInvariant)?;
        let scheduled_total = self
            .scheduled_atoms
            .checked_add(scheduled_atoms)
            .ok_or(EmissionError::Overflow)?;
        let interval_scheduled_atoms_remaining = self
            .interval_scheduled_atoms_remaining
            .checked_sub(scheduled_atoms)
            .ok_or(EmissionError::StateInvariant)?;
        let cuts_remaining = self
            .cuts_remaining
            .checked_sub(1)
            .ok_or(EmissionError::StateInvariant)?;

        self.height = height;
        self.cuts_remaining = cuts_remaining;
        self.interval_scheduled_atoms_remaining = interval_scheduled_atoms_remaining;
        self.unscheduled_atoms = unscheduled_atoms;
        self.scheduled_atoms = scheduled_total;
        self.split_carry = split_carry;

        Ok(CutReward {
            height,
            interval: self.interval,
            scheduled_atoms,
            scheduled_work_atoms,
            scheduled_stake_atoms,
        })
    }

    pub fn validate(&self) -> Result<(), EmissionError> {
        let days = self.policy.days();
        let expected_interval = days.interval_of_cut(self.height).unwrap_or(0);
        let interval_end = days
            .interval_end(self.interval)
            .ok_or(EmissionError::HeightOverflow)?;
        let expected_split_carry = self
            .scheduled_atoms
            .checked_mul(self.policy.work_share_numerator())
            .ok_or(EmissionError::Overflow)?
            % self.policy.share_denominator();
        if self
            .unscheduled_atoms
            .checked_add(self.scheduled_atoms)
            .ok_or(EmissionError::Overflow)?
            != self.policy.emission_budget_atoms()
            || self.interval != expected_interval
            || self.height.checked_add(self.cuts_remaining) != Some(interval_end)
            || self.interval_scheduled_atoms_remaining > self.unscheduled_atoms
            || self.release_carry >= self.policy.reduction_denominator()
            || self.split_carry >= self.policy.share_denominator()
            || (self.cuts_remaining == 0 && self.interval_scheduled_atoms_remaining != 0)
            || self.split_carry != expected_split_carry
        {
            return Err(EmissionError::StateInvariant);
        }
        Ok(())
    }

    pub fn from_record(
        policy: EmissionPolicy,
        record: EmissionStateRecord,
    ) -> Result<Self, EmissionStateRecordError> {
        record.state(policy)
    }

    pub fn record(&self) -> EmissionStateRecord {
        EmissionStateRecord::from_state(self)
    }

    pub fn commitment(&self) -> Hash384 {
        self.record().commitment()
    }

    /// Builds the next schedule state without mutating the source state.
    pub fn transition(&self) -> Result<(Self, CutReward), EmissionError> {
        let mut next = self.clone();
        let scheduled_reward = next.next_cut_reward()?;
        Ok((next, scheduled_reward))
    }

    fn begin_interval(&mut self) -> Result<(), EmissionError> {
        self.interval = self
            .interval
            .checked_add(1)
            .ok_or(EmissionError::IntervalOverflow)?;
        self.cuts_remaining = self
            .policy
            .days()
            .day_length(self.interval)
            .ok_or(EmissionError::HeightOverflow)?;
        if self.unscheduled_atoms == 0 {
            self.interval_scheduled_atoms_remaining = 0;
            self.release_carry = 0;
            return Ok(());
        }
        let (amount, carry) = self
            .policy
            .release_amount(self.unscheduled_atoms, self.release_carry)?;
        self.interval_scheduled_atoms_remaining = amount;
        self.release_carry = carry;
        Ok(())
    }

    fn scheduled_cut_subsidy(&self) -> Result<u128, EmissionError> {
        let divisor = u128::from(self.cuts_remaining);
        if divisor == 0 {
            return Err(EmissionError::StateInvariant);
        }
        let quotient = self.interval_scheduled_atoms_remaining / divisor;
        let remainder = self.interval_scheduled_atoms_remaining % divisor;
        quotient
            .checked_add(u128::from(remainder != 0))
            .ok_or(EmissionError::Overflow)
    }
}

impl EmissionStateRecord {
    pub fn from_state(state: &EmissionState) -> Self {
        let mut encoder = Encoder::default();
        encoder.u16(EMISSION_STATE_RECORD_VERSION);
        encoder.u64(state.height);
        encoder.u64(state.interval);
        encoder.u64(state.cuts_remaining);
        encoder.u128(state.interval_scheduled_atoms_remaining);
        encoder.u128(state.unscheduled_atoms);
        encoder.u128(state.scheduled_atoms);
        encoder.u128(state.release_carry);
        encoder.u128(state.split_carry);
        let bytes: [u8; EMISSION_STATE_RECORD_BYTES] = encoder
            .finish()
            .try_into()
            .expect("fixed emission-state encoding length");
        Self { bytes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EmissionStateRecordError> {
        let bytes: [u8; EMISSION_STATE_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| EmissionStateRecordError::WrongLength)?;
        let record = Self { bytes };
        record.fields()?;
        Ok(record)
    }

    pub const fn as_bytes(&self) -> &[u8; EMISSION_STATE_RECORD_BYTES] {
        &self.bytes
    }

    pub fn commitment(self) -> Hash384 {
        sha384_domain_hash(EMISSION_STATE_DOMAIN, &[&self.bytes])
    }

    pub fn require_height(self, height: u64) -> Result<(), EmissionStateRecordError> {
        (self.fields()?.height == height)
            .then_some(())
            .ok_or(EmissionStateRecordError::Height)
    }

    pub fn state(self, policy: EmissionPolicy) -> Result<EmissionState, EmissionStateRecordError> {
        let fields = self.fields()?;
        let state = EmissionState {
            policy,
            height: fields.height,
            interval: fields.interval,
            cuts_remaining: fields.cuts_remaining,
            interval_scheduled_atoms_remaining: fields.interval_scheduled_atoms_remaining,
            unscheduled_atoms: fields.unscheduled_atoms,
            scheduled_atoms: fields.scheduled_atoms,
            release_carry: fields.release_carry,
            split_carry: fields.split_carry,
        };
        state.validate()?;
        Ok(state)
    }

    /// Verifies that this record follows one exact schedule transition.
    pub fn require_successor_of(
        self,
        previous: &EmissionState,
    ) -> Result<CutReward, EmissionStateRecordError> {
        let (expected, scheduled_reward) = previous.transition()?;
        (self == expected.record())
            .then_some(scheduled_reward)
            .ok_or(EmissionStateRecordError::Successor)
    }

    fn fields(self) -> Result<EmissionStateFields, EmissionStateRecordError> {
        let mut decoder = Decoder::new(&self.bytes);
        if decoder.u16()? != EMISSION_STATE_RECORD_VERSION {
            return Err(EmissionStateRecordError::UnsupportedVersion);
        }
        let fields = EmissionStateFields {
            height: decoder.u64()?,
            interval: decoder.u64()?,
            cuts_remaining: decoder.u64()?,
            interval_scheduled_atoms_remaining: decoder.u128()?,
            unscheduled_atoms: decoder.u128()?,
            scheduled_atoms: decoder.u128()?,
            release_carry: decoder.u128()?,
            split_carry: decoder.u128()?,
        };
        decoder.ensure_finished()?;
        Ok(fields)
    }
}

#[derive(Clone, Copy)]
struct EmissionStateFields {
    height: u64,
    interval: u64,
    cuts_remaining: u64,
    interval_scheduled_atoms_remaining: u128,
    unscheduled_atoms: u128,
    scheduled_atoms: u128,
    release_carry: u128,
    split_carry: u128,
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
