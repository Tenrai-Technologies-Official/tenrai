use super::{
    EpochAttendanceSummary, PosState, PosStateError, PosStateUpdate, ValidatorRecordError,
};
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use thiserror::Error;

/// Result of applying one closed attendance summary to validator state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidatorInactivityTransition {
    NoChange,
    Applied(Box<ValidatorInactivityUpdate>),
}

impl ValidatorInactivityTransition {
    pub fn update(&self) -> Option<&PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some(update.state_update()),
        }
    }

    pub fn into_update(self) -> Option<PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some((*update).into_state_update()),
        }
    }
}

/// One bounded validator-registry update derived from closed QC attendance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorInactivityUpdate {
    summary_epoch: u64,
    newly_jailed: u16,
    state_update: PosStateUpdate,
}

impl ValidatorInactivityUpdate {
    pub const fn summary_epoch(&self) -> u64 {
        self.summary_epoch
    }

    pub const fn newly_jailed(&self) -> u16 {
        self.newly_jailed
    }

    pub const fn state_update(&self) -> &PosStateUpdate {
        &self.state_update
    }

    pub fn into_state_update(self) -> PosStateUpdate {
        self.state_update
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidatorInactivityError {
    #[error("the attendance member count does not fit the validator-jail transition")]
    MemberCount,
    #[error("the closed attendance epoch overflowed")]
    SummaryEpochOverflow,
    #[error("a closed attendance result was applied outside its successor epoch")]
    SummaryOutsideSuccessorEpoch,
    #[error(transparent)]
    State(#[from] PosStateError),
    #[error(transparent)]
    Validator(#[from] ValidatorRecordError),
}

/// Applies a closed attendance result during its immediate successor epoch.
pub fn apply_validator_inactivity<V, P, Q>(
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
    pending_exit_reader: &Q,
    execution_epoch: u64,
    summary: &EpochAttendanceSummary,
    jail_epochs: u64,
) -> Result<ValidatorInactivityTransition, ValidatorInactivityError>
where
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    let successor_epoch = summary
        .epoch()
        .checked_add(1)
        .ok_or(ValidatorInactivityError::SummaryEpochOverflow)?;
    if successor_epoch != execution_epoch {
        return Err(ValidatorInactivityError::SummaryOutsideSuccessorEpoch);
    }

    let mut replacements = Vec::with_capacity(summary.member_ids().len());
    let mut newly_jailed = 0_u16;

    for (index, validator_id) in summary.member_ids().iter().copied().enumerate() {
        let member_index =
            u8::try_from(index).map_err(|_| ValidatorInactivityError::MemberCount)?;
        let Some(validator) = state.validator(validator_reader, validator_id)? else {
            continue;
        };
        if !validator.is_eligible() {
            continue;
        }
        match validator.last_attendance_epoch() {
            Some(epoch) if summary.epoch() < epoch => {
                return Err(ValidatorRecordError::AttendanceEpochRegression.into());
            }
            Some(epoch) if summary.epoch() == epoch => continue,
            _ => {}
        }
        let Some(next) = validator.record_attendance(
            summary.epoch(),
            summary.is_qualified(member_index),
            jail_epochs,
        )?
        else {
            continue;
        };
        if next.jailed_until_epoch() > validator.jailed_until_epoch() {
            newly_jailed = newly_jailed
                .checked_add(1)
                .ok_or(ValidatorInactivityError::MemberCount)?;
        }
        replacements.push(next);
    }

    if replacements.is_empty() {
        return Ok(ValidatorInactivityTransition::NoChange);
    }

    let mut overlay = state.overlay(validator_reader, position_reader, pending_exit_reader);
    for validator in replacements {
        if overlay.replace_validator(validator)?.is_none() {
            return Err(PosStateError::ExpectedValidatorMissing.into());
        }
    }
    let state_update = overlay.finish()?;
    Ok(ValidatorInactivityTransition::Applied(Box::new(
        ValidatorInactivityUpdate {
            summary_epoch: summary.epoch(),
            newly_jailed,
            state_update,
        },
    )))
}

#[cfg(test)]
#[path = "tests/inactivity.rs"]
mod tests;
