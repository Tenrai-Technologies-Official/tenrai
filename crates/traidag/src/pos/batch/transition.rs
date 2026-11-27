use super::{StakeExecutionContext, StakeExecutionError};
use crate::pos::{
    AppliedSlash, PosStage, PosStageError, PreparedPosStageUpdate, StakePositionKind,
    StakePositionLifecycle, StakePositionRecord, StakeRegistration, ValidatorLifecycle,
    ValidatorPositionIndex, ValidatorPositionIndexUpdate, ValidatorRecord, VerifiedEquivocation,
    stake_position_id, validator_id, validator_position_walk_limits,
};
use crate::{NativeOperation, ValidatorOverlayEndpoint};
use tenrai_primitives::Hash384;

mod exits;
use exits::*;

/// Prepares the PoS part of one native operation without changing the shared state.
pub(crate) fn prepare_stake_operation<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    registration: &StakeRegistration,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let transaction = registration.transaction();
    let operation = transaction
        .body()
        .operation()
        .expect("validated native transaction has an operation");
    let chain_id = transaction.body().chain_id();
    let transaction_id = transaction.transaction_id();

    match operation {
        NativeOperation::Register {
            consensus_public_key,
            endpoint,
            owner_lock,
            reward_lock,
            self_bond_amount,
            commission_bps,
        } => prepare_registration(
            context,
            stakes,
            chain_id,
            transaction_id,
            *consensus_public_key,
            endpoint.clone(),
            *owner_lock,
            *reward_lock,
            *self_bond_amount,
            *commission_bps,
        ),
        NativeOperation::Bond {
            validator_id,
            owner_lock,
            reward_lock,
            amount,
        } => prepare_bond(
            context,
            stakes,
            chain_id,
            transaction_id,
            *validator_id,
            *owner_lock,
            *reward_lock,
            *amount,
        ),
        NativeOperation::Exit {
            validator_id,
            expected_owner_nonce,
        } => prepare_exit(context, stakes, *validator_id, *expected_owner_nonce),
        NativeOperation::Unbond {
            position_id,
            expected_position_nonce,
        } => prepare_unbond(context, stakes, *position_id, *expected_position_nonce),
        NativeOperation::Withdraw {
            position_id,
            expected_position_nonce,
        } => prepare_withdraw(
            context,
            stakes,
            *position_id,
            *expected_position_nonce,
            registration.released_principal(),
        ),
        NativeOperation::Rotate {
            validator_id,
            expected_owner_nonce,
            new_consensus_public_key,
            endpoint,
        } => prepare_rotation(
            context,
            stakes,
            *validator_id,
            *expected_owner_nonce,
            *new_consensus_public_key,
            endpoint.clone(),
        ),
        NativeOperation::Commission {
            validator_id,
            expected_owner_nonce,
            commission_bps,
        } => prepare_commission(
            context,
            stakes,
            *validator_id,
            *expected_owner_nonce,
            *commission_bps,
        ),
        NativeOperation::Endpoint {
            validator_id,
            expected_owner_nonce,
            expected_consensus_key_version,
            consensus_public_key,
            endpoint,
        } => prepare_endpoint_update(
            context,
            stakes,
            *validator_id,
            *expected_owner_nonce,
            *expected_consensus_key_version,
            *consensus_public_key,
            endpoint.clone(),
        ),
        NativeOperation::RewardLock {
            position_id,
            expected_position_nonce,
            new_reward_lock,
        } => prepare_reward_lock(
            stakes,
            *position_id,
            *expected_position_nonce,
            *new_reward_lock,
        ),
        NativeOperation::Heartbeat {
            validator_id,
            expected_consensus_key_version,
            expected_heartbeat_epoch,
        } => prepare_heartbeat(
            context,
            stakes,
            *validator_id,
            *expected_consensus_key_version,
            *expected_heartbeat_epoch,
        ),
        NativeOperation::Evidence { .. } => {
            let Some(evidence) = registration.verified_equivocation() else {
                // Evidence past the cut-wide cap gets a no-effect receipt.
                return Ok(None);
            };
            prepare_evidence(context, stakes, evidence)
        }
        NativeOperation::PrivateEnter { .. } | NativeOperation::PrivateRegister { .. } => {
            Err(StakeExecutionError::PrivateEnterTransaction)
        }
    }
}

/// Burns the validator bond, detaches delegations, and applies the bounded delegation slash.
fn prepare_evidence<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    evidence: &VerifiedEquivocation,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    evidence.reverify(context.rules().chain_id())?;
    let validator_id = evidence.validator_id();
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        // A withdrawn self-bond released the validator, so old evidence cannot touch those funds.
        return Ok(None);
    };
    let positions = validator_positions(context, stakes, &validator)?;
    let mut pending_exits = Vec::new();
    let mut burned_principal = 0_u128;
    let mut detached = Vec::new();
    for position in &positions {
        if matches!(
            position.lifecycle(),
            StakePositionLifecycle::ExitRequested { .. }
        ) {
            pending_exits.push(
                crate::pos::queued_exit_for(position)
                    .ok_or(StakeExecutionError::ValidatorPositionIndexState)?,
            );
        }
        let slash_atoms = match position.kind() {
            StakePositionKind::SelfBond => position.principal_atoms(),
            StakePositionKind::Delegated => {
                let slash_atoms = delegated_slash_atoms(
                    position.principal_atoms(),
                    context
                        .rule_set_parameters()
                        .delegator_equivocation_slash_bps(),
                )?;
                detached.push(position.slash_and_detach(
                    slash_atoms,
                    context.finalized_height(),
                    context.unbonding,
                )?);
                slash_atoms
            }
        };
        burned_principal = burned_principal
            .checked_add(slash_atoms)
            .ok_or(StakeExecutionError::SlashArithmetic)?;
    }
    let applied_slash = AppliedSlash::new(
        validator_id,
        validator.self_bond_position_id(),
        evidence.evidence_id(),
        evidence.evidence_height(),
        validator.live_position_index_root(),
        validator.live_position_count(),
        burned_principal,
    );
    stakes
        .prepare(move |overlay| {
            for position in positions {
                if position.kind() == StakePositionKind::SelfBond
                    && overlay.remove_position(position.position_id())?.is_none()
                {
                    return Err(crate::PosStateError::ExpectedPositionMissing);
                }
            }
            for position in detached {
                if overlay.replace_position(position)?.is_none() {
                    return Err(crate::PosStateError::ExpectedPositionMissing);
                }
            }
            for pending_exit in pending_exits {
                overlay.dequeue_exit(pending_exit)?;
            }
            if overlay.remove_validator(validator_id)?.is_none() {
                return Err(crate::PosStateError::ExpectedValidatorMissing);
            }
            Ok(())
        })
        .map(|prepared| Some(prepared.with_applied_slash(applied_slash)))
        .map_err(map_pos_stage_error)
}

fn delegated_slash_atoms(
    principal_atoms: u128,
    delegator_equivocation_slash_bps: u16,
) -> Result<u128, StakeExecutionError> {
    const BASIS_POINTS: u128 = 10_000;

    let rate = u128::from(delegator_equivocation_slash_bps);
    let whole = (principal_atoms / BASIS_POINTS)
        .checked_mul(rate)
        .ok_or(StakeExecutionError::SlashArithmetic)?;
    let remainder = (principal_atoms % BASIS_POINTS)
        .checked_mul(rate)
        .ok_or(StakeExecutionError::SlashArithmetic)?
        / BASIS_POINTS;
    whole
        .checked_add(remainder)
        .ok_or(StakeExecutionError::SlashArithmetic)
}

fn validator_positions<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator: &ValidatorRecord,
) -> Result<Vec<StakePositionRecord>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    if validator.live_position_count() == 0
        || validator.live_position_count() > context.max_positions_per_validator()
    {
        return Err(StakeExecutionError::ValidatorPositionIndexState);
    }

    let index = ValidatorPositionIndex::from_root(
        validator.validator_id(),
        validator.live_position_index_root(),
    );
    let index_reader = stakes.position_index_reader();
    let position_ids = index.position_ids(
        &index_reader,
        validator_position_walk_limits(context.max_positions_per_validator())?,
    )?;
    if position_ids.len() != validator.live_position_count() as usize
        || position_ids
            .binary_search(&validator.self_bond_position_id())
            .is_err()
    {
        return Err(StakeExecutionError::ValidatorPositionIndexState);
    }

    let mut positions = Vec::with_capacity(position_ids.len());
    for position_id in position_ids {
        let position = stakes
            .position(position_id)
            .map_err(map_pos_stage_error)?
            .ok_or(StakeExecutionError::ValidatorPositionIndexState)?;
        if position.validator_id() != validator.validator_id()
            || position.validator_generation() != validator.penalty_generation()
            || (position_id == validator.self_bond_position_id()
                && (position.kind() != StakePositionKind::SelfBond
                    || position.owner_lock() != validator.owner_lock()))
            || (position_id != validator.self_bond_position_id()
                && position.kind() != StakePositionKind::Delegated)
        {
            return Err(StakeExecutionError::ValidatorPositionIndexState);
        }
        positions.push(position);
    }
    Ok(positions)
}

#[allow(clippy::too_many_arguments)]
fn prepare_registration<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    chain_id: Hash384,
    transaction_id: Hash384,
    consensus_public_key: [u8; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
    endpoint: ValidatorOverlayEndpoint,
    owner_lock: tenrai_primitives::SpendLock,
    reward_lock: tenrai_primitives::SpendLock,
    self_bond_amount: u128,
    commission_bps: u16,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    if !context
        .stake_admission_policy()
        .meets_self_bond_minimum(self_bond_amount)
    {
        return Ok(None);
    }
    if !context
        .stake_admission_policy()
        .valid_validator_commission_bps(commission_bps)
    {
        return Ok(None);
    }
    let validator_id = validator_id(chain_id, transaction_id);
    let position_id = stake_position_id(chain_id, transaction_id, 0);
    if stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
        .is_some()
        || stakes
            .position(position_id)
            .map_err(map_pos_stage_error)?
            .is_some()
    {
        return Ok(None);
    }
    if stakes.validator_count().map_err(map_pos_stage_error)?
        >= u128::from(context.max_validator_records())
    {
        return Ok(None);
    }
    if stakes.position_count().map_err(map_pos_stage_error)? >= context.max_stake_positions() {
        return Ok(None);
    }
    if stakes
        .consensus_key_is_reserved(&consensus_public_key, None, context.max_validator_records())
        .map_err(map_pos_stage_error)?
    {
        return Ok(None);
    }
    if stakes
        .endpoint_is_reserved(&endpoint, None, context.max_validator_records())
        .map_err(map_pos_stage_error)?
    {
        return Ok(None);
    }
    let position_index = ValidatorPositionIndex::empty(validator_id);
    let position_index_update = position_index.insert(
        &stakes.position_index_reader(),
        position_id,
        context.max_positions_per_validator(),
    )?;
    let validator = ValidatorRecord::new_with_position_index_and_commission(
        validator_id,
        owner_lock,
        0,
        0,
        consensus_public_key,
        endpoint,
        position_id,
        position_index_update.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
        commission_bps,
    )?
    .with_last_heartbeat_epoch(context.current_epoch())
    .with_eligible_after_epoch(context.validator_activation_epoch());
    let position = StakePositionRecord::new(
        position_id,
        owner_lock,
        reward_lock,
        validator_id,
        0,
        self_bond_amount,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )?;
    stakes
        .prepare_with_validator_position_updates(
            vec![ValidatorPositionIndexUpdate::new(
                validator_id,
                position_index_update,
            )],
            |overlay| {
                overlay.insert_validator(validator)?;
                overlay.insert_position(position, context.max_stake_positions())?;
                Ok(())
            },
        )
        .map(Some)
        .map_err(map_pos_stage_error)
}

#[allow(clippy::too_many_arguments)]
fn prepare_bond<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    chain_id: Hash384,
    transaction_id: Hash384,
    validator_id: Hash384,
    owner_lock: tenrai_primitives::SpendLock,
    reward_lock: tenrai_primitives::SpendLock,
    amount: u128,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    if !context
        .stake_admission_policy()
        .meets_delegation_minimum(amount)
    {
        return Ok(None);
    }
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    if validator.lifecycle() != ValidatorLifecycle::Eligible {
        return Ok(None);
    }
    let position_id = stake_position_id(chain_id, transaction_id, 0);
    if stakes
        .position(position_id)
        .map_err(map_pos_stage_error)?
        .is_some()
    {
        return Ok(None);
    }
    if validator.live_position_count() >= context.max_positions_per_validator() {
        return Ok(None);
    }
    if stakes.position_count().map_err(map_pos_stage_error)? >= context.max_stake_positions() {
        return Ok(None);
    }
    let position_index =
        ValidatorPositionIndex::from_root(validator_id, validator.live_position_index_root());
    let position_index_update = position_index.insert(
        &stakes.position_index_reader(),
        position_id,
        context.max_positions_per_validator(),
    )?;
    let next_validator = validator.add_live_position(
        position_index_update.root(),
        context.max_positions_per_validator(),
    )?;
    let position = StakePositionRecord::new(
        position_id,
        owner_lock,
        reward_lock,
        validator_id,
        validator.penalty_generation(),
        amount,
        0,
        StakePositionKind::Delegated,
        StakePositionLifecycle::Bonded,
    )?;
    stakes
        .prepare_with_validator_position_updates(
            vec![ValidatorPositionIndexUpdate::new(
                validator_id,
                position_index_update,
            )],
            |overlay| {
                overlay.replace_validator(next_validator)?;
                overlay.insert_position(position, context.max_stake_positions())?;
                Ok(())
            },
        )
        .map(Some)
        .map_err(map_pos_stage_error)
}

#[cfg(test)]
mod tests;
