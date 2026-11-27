use super::*;

/// A validator exit unbonds every bonded position; delegations stay withdrawable only by their owners.
pub(super) fn prepare_exit<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator_id: Hash384,
    expected_owner_nonce: u64,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    if validator.owner_nonce() != expected_owner_nonce
        || validator.lifecycle() != ValidatorLifecycle::Eligible
    {
        return Ok(None);
    }
    let next = validator.request_exit(expected_owner_nonce)?;
    let exits = validator_positions(context, stakes, &validator)?
        .into_iter()
        .filter(|position| position.lifecycle() == StakePositionLifecycle::Bonded)
        .map(|position| {
            let position =
                position.request_exit(position.position_nonce(), context.finalized_height())?;
            let queued = crate::pos::queued_exit_for(&position)
                .expect("a position that requested an exit carries its request height");
            Ok::<_, StakeExecutionError>((position, queued))
        })
        .collect::<Result<Vec<_>, _>>()?;
    stakes
        .prepare(|overlay| {
            overlay.replace_validator(next)?;
            for (position, queued) in exits {
                overlay.replace_position(position)?;
                overlay.enqueue_exit(queued)?;
            }
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_unbond<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    position_id: Hash384,
    expected_position_nonce: u64,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(position) = stakes.position(position_id).map_err(map_pos_stage_error)? else {
        return Ok(None);
    };
    if position.position_nonce() != expected_position_nonce
        || position.lifecycle() != StakePositionLifecycle::Bonded
    {
        return Ok(None);
    }
    if position.kind() == StakePositionKind::SelfBond {
        let Some(validator) = stakes
            .validator(position.validator_id())
            .map_err(map_pos_stage_error)?
        else {
            return Ok(None);
        };
        if validator.lifecycle() != ValidatorLifecycle::ExitRequested {
            return Ok(None);
        }
    }
    let next = position.request_exit(expected_position_nonce, context.finalized_height())?;
    let queued = crate::pos::queued_exit_for(&next)
        .expect("a position that requested an exit carries its request height");
    stakes
        .prepare(|overlay| {
            overlay.replace_position(next)?;
            overlay.enqueue_exit(queued)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_withdraw<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    position_id: Hash384,
    expected_position_nonce: u64,
    released_principal: u128,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(position) = stakes.position(position_id).map_err(map_pos_stage_error)? else {
        return Ok(None);
    };
    if position.position_nonce() != expected_position_nonce
        || position.principal_atoms() != released_principal
        || !position.is_withdrawable_at(context.finalized_height())
    {
        return Ok(None);
    }
    position.withdrawable_principal(expected_position_nonce, context.finalized_height())?;
    let validator = stakes
        .validator(position.validator_id())
        .map_err(map_pos_stage_error)?;
    let Some(validator) = validator else {
        if !position.can_outlive_validator() {
            return Err(StakeExecutionError::ValidatorPositionIndexState);
        }
        return stakes
            .prepare(|overlay| {
                if overlay.remove_position(position_id)?.is_none() {
                    return Err(crate::PosStateError::ExpectedPositionMissing);
                }
                Ok(())
            })
            .map(Some)
            .map_err(map_pos_stage_error);
    };
    let withdraws_self_bond = position.kind() == StakePositionKind::SelfBond;
    let detached_positions = if withdraws_self_bond {
        if validator.lifecycle() != ValidatorLifecycle::ExitRequested
            || validator.self_bond_position_id() != position_id
        {
            return Ok(None);
        }
        let other_positions = validator_positions(context, stakes, &validator)?
            .into_iter()
            .filter(|held| held.position_id() != position_id)
            .collect::<Vec<_>>();
        let mut detached = Vec::with_capacity(other_positions.len());
        for held in other_positions {
            if !matches!(held.lifecycle(), StakePositionLifecycle::Unbonding(_))
                || !held.is_withdrawable_at(context.finalized_height())
            {
                return Ok(None);
            }
            detached.push(held.detach_from_validator(context.finalized_height())?);
        }
        detached
    } else {
        Vec::new()
    };
    let (next_validator, position_index_updates) = if withdraws_self_bond {
        (None, Vec::new())
    } else {
        let position_index = ValidatorPositionIndex::from_root(
            position.validator_id(),
            validator.live_position_index_root(),
        );
        let position_index_update = position_index.remove(
            &stakes.position_index_reader(),
            position_id,
            context.max_positions_per_validator(),
        )?;
        (
            Some(validator.remove_delegated_position(position_index_update.root())?),
            vec![ValidatorPositionIndexUpdate::new(
                position.validator_id(),
                position_index_update,
            )],
        )
    };
    stakes
        .prepare_with_validator_position_updates(position_index_updates, |overlay| {
            let removed = overlay.remove_position(position_id)?;
            if removed.is_none() {
                return Err(crate::PosStateError::ExpectedPositionMissing);
            }
            for detached in detached_positions {
                overlay.replace_position(detached)?;
            }
            match next_validator {
                Some(next) => {
                    overlay.replace_validator(next)?;
                }
                None => {
                    let removed = overlay.remove_validator(position.validator_id())?;
                    if removed.is_none() {
                        return Err(crate::PosStateError::ExpectedValidatorMissing);
                    }
                }
            }
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_heartbeat<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator_id: Hash384,
    expected_consensus_key_version: u64,
    expected_heartbeat_epoch: u64,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    let Some(next) = validator.record_heartbeat(
        expected_consensus_key_version,
        expected_heartbeat_epoch,
        context.current_epoch(),
    ) else {
        return Ok(None);
    };
    stakes
        .prepare(|overlay| {
            overlay.replace_validator(next)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_rotation<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator_id: Hash384,
    expected_owner_nonce: u64,
    public_key: [u8; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
    endpoint: ValidatorOverlayEndpoint,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    if validator.owner_nonce() != expected_owner_nonce
        || validator.lifecycle() != ValidatorLifecycle::Eligible
        || validator.consensus_public_key() == &public_key
        || validator.pending_consensus_key().is_some()
        || validator.pending_endpoint().is_some()
    {
        return Ok(None);
    }
    if stakes
        .consensus_key_is_reserved(
            &public_key,
            Some(validator_id),
            context.max_validator_records(),
        )
        .map_err(map_pos_stage_error)?
    {
        return Ok(None);
    }
    if stakes
        .endpoint_is_reserved(
            &endpoint,
            Some(validator_id),
            context.max_validator_records(),
        )
        .map_err(map_pos_stage_error)?
    {
        return Ok(None);
    }
    let next = validator.schedule_key_rotation(
        expected_owner_nonce,
        public_key,
        endpoint,
        context.pending_key_activation_epoch(),
    )?;
    stakes
        .prepare(|overlay| {
            overlay.replace_validator(next)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_endpoint_update<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator_id: Hash384,
    expected_owner_nonce: u64,
    expected_consensus_key_version: u64,
    consensus_public_key: [u8; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
    endpoint: ValidatorOverlayEndpoint,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    if validator.owner_nonce() != expected_owner_nonce
        || validator.lifecycle() != ValidatorLifecycle::Eligible
        || validator.consensus_key_version() != expected_consensus_key_version
        || validator.consensus_public_key() != &consensus_public_key
        || validator.endpoint() == &endpoint
        || validator.pending_consensus_key().is_some()
        || validator.pending_endpoint().is_some()
    {
        return Ok(None);
    }
    if stakes
        .endpoint_is_reserved(
            &endpoint,
            Some(validator_id),
            context.max_validator_records(),
        )
        .map_err(map_pos_stage_error)?
    {
        return Ok(None);
    }
    let next = validator.schedule_endpoint_update(
        expected_owner_nonce,
        endpoint,
        context.pending_endpoint_activation_epoch(),
    )?;
    stakes
        .prepare(|overlay| {
            overlay.replace_validator(next)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_commission<V, P, Q>(
    context: StakeExecutionContext,
    stakes: &PosStage<'_, V, P, Q>,
    validator_id: Hash384,
    expected_owner_nonce: u64,
    commission_bps: u16,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(validator) = stakes
        .validator(validator_id)
        .map_err(map_pos_stage_error)?
    else {
        return Ok(None);
    };
    if validator.owner_nonce() != expected_owner_nonce
        || validator.lifecycle() != ValidatorLifecycle::Eligible
        || validator.commission_bps() == commission_bps
        || validator.pending_commission().is_some()
        || !context
            .stake_admission_policy()
            .valid_validator_commission_bps(commission_bps)
    {
        return Ok(None);
    }
    let next = validator.schedule_commission(
        expected_owner_nonce,
        commission_bps,
        context.pending_commission_activation_epoch(),
        context.stake_admission_policy(),
    )?;
    stakes
        .prepare(|overlay| {
            overlay.replace_validator(next)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn prepare_reward_lock<V, P, Q>(
    stakes: &PosStage<'_, V, P, Q>,
    position_id: Hash384,
    expected_position_nonce: u64,
    reward_lock: tenrai_primitives::SpendLock,
) -> Result<Option<PreparedPosStageUpdate>, StakeExecutionError>
where
    V: crate::patricia::NodeReader,
    P: crate::patricia::NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let Some(position) = stakes.position(position_id).map_err(map_pos_stage_error)? else {
        return Ok(None);
    };
    if position.position_nonce() != expected_position_nonce
        || matches!(
            position.lifecycle(),
            StakePositionLifecycle::Unbonding(_) | StakePositionLifecycle::DetachedUnbonding { .. }
        )
        || position.reward_lock() == reward_lock
    {
        return Ok(None);
    }
    let next = position.change_reward_lock(expected_position_nonce, reward_lock)?;
    stakes
        .prepare(|overlay| {
            overlay.replace_position(next)?;
            Ok(())
        })
        .map(Some)
        .map_err(map_pos_stage_error)
}

pub(super) fn map_pos_stage_error(error: PosStageError) -> StakeExecutionError {
    match error {
        PosStageError::NodeConflict => StakeExecutionError::PosNodeConflict,
        PosStageError::StaleValidatorPositionIndex
        | PosStageError::UncommittedValidatorPositionIndex => {
            StakeExecutionError::ValidatorPositionIndexState
        }
        PosStageError::ValidatorPositionIndex(error) => {
            StakeExecutionError::ValidatorPositionIndex(error)
        }
        PosStageError::State(error) => StakeExecutionError::PosState(error),
        PosStageError::ValidatorUpdate(error) => StakeExecutionError::ValidatorUpdate(error),
        PosStageError::StakeRelease(error) => StakeExecutionError::StakeRelease(error),
        PosStageError::Inactivity(error) => StakeExecutionError::ValidatorInactivity(error),
    }
}
