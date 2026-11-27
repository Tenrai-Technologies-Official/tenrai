use super::{PosState, PosStateError, PosStateUpdate, ValidatorRecordError};
use crate::ConsensusProfile;
use crate::patricia::{NodeReader, WalkLimits};
use thiserror::Error;

/// Result of an epoch-boundary validator-registry transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidatorUpdateTransition {
    NoChange,
    Applied(Box<ValidatorUpdate>),
}

impl ValidatorUpdateTransition {
    pub fn update(&self) -> Option<&PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some(update.as_ref().state_update()),
        }
    }

    pub fn into_update(self) -> Option<PosStateUpdate> {
        match self {
            Self::NoChange => None,
            Self::Applied(update) => Some((*update).into_state_update()),
        }
    }
}

/// Scheduled validator updates prepared at one epoch boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorUpdate {
    epoch: u64,
    activated_validator_count: u32,
    state_update: PosStateUpdate,
}

impl ValidatorUpdate {
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn activated_validator_count(&self) -> u32 {
        self.activated_validator_count
    }

    pub const fn state_update(&self) -> &PosStateUpdate {
        &self.state_update
    }

    pub fn into_state_update(self) -> PosStateUpdate {
        self.state_update
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidatorUpdateError {
    #[error("validator registry exceeds the profiled validator-update bound")]
    ValidatorLimit,
    #[error("activated validator count overflowed")]
    ActivationCountOverflow,
    #[error(transparent)]
    State(#[from] PosStateError),
    #[error(transparent)]
    Validator(#[from] ValidatorRecordError),
}

/// Activates scheduled validator changes at an epoch boundary.
pub fn activate_scheduled_validator_updates<V, P, Q>(
    profile: ConsensusProfile,
    finalized_height: u64,
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
    pending_exit_reader: &Q,
) -> Result<ValidatorUpdateTransition, ValidatorUpdateError>
where
    V: NodeReader,
    P: NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let epoch_rules = profile.epoch_rules();
    if !epoch_rules.is_epoch_activation_boundary(finalized_height) {
        return Ok(ValidatorUpdateTransition::NoChange);
    }

    let activation_epoch = epoch_rules.epoch_at_finalized_height(finalized_height);
    let limits = profile.epoch_snapshot_limits();
    if state.validator_count(validator_reader)? > u128::from(limits.max_validator_records()) {
        return Err(ValidatorUpdateError::ValidatorLimit);
    }

    let max_nodes = usize::try_from(limits.max_nodes_per_map())
        .map_err(|_| ValidatorUpdateError::ValidatorLimit)?;
    let max_records = usize::try_from(limits.max_validator_records())
        .map_err(|_| ValidatorUpdateError::ValidatorLimit)?;
    let validators =
        state.validator_records(validator_reader, WalkLimits::new(max_nodes, max_records))?;

    let mut replacements = Vec::new();
    for validator in validators {
        let mut next = validator;
        let mut changed = false;
        if let Some(updated) = next.activate_pending_consensus_key(activation_epoch)? {
            next = updated;
            changed = true;
        }
        if let Some(updated) = next.activate_pending_commission(activation_epoch)? {
            next = updated;
            changed = true;
        }
        if let Some(updated) = next.activate_pending_endpoint(activation_epoch)? {
            next = updated;
            changed = true;
        }
        if changed {
            replacements.push(next);
        }
    }
    if replacements.is_empty() {
        return Ok(ValidatorUpdateTransition::NoChange);
    }
    let activated_validator_count = u32::try_from(replacements.len())
        .map_err(|_| ValidatorUpdateError::ActivationCountOverflow)?;

    let mut overlay = state.overlay(validator_reader, position_reader, pending_exit_reader);
    for validator in replacements {
        if overlay.replace_validator(validator)?.is_none() {
            return Err(PosStateError::ExpectedValidatorMissing.into());
        }
    }
    let state_update = overlay.finish()?;

    Ok(ValidatorUpdateTransition::Applied(Box::new(
        ValidatorUpdate {
            epoch: activation_epoch,
            activated_validator_count,
            state_update,
        },
    )))
}

#[cfg(test)]
#[path = "tests/validator_update.rs"]
mod tests;
