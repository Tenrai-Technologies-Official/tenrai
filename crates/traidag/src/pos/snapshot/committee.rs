use super::*;

#[derive(Clone, Copy)]
pub(in crate::pos) struct CommitteeRules {
    pub(in crate::pos) chain_id: Hash384,
    pub(in crate::pos) protocol_version: u16,
    pub(in crate::pos) committee_limits: crate::CommitteeLimits,
    pub(in crate::pos) max_positions_per_validator: u32,
    pub(in crate::pos) heartbeat_grace_epochs: u64,
}

pub(in crate::pos) fn derive_committee(
    committee_rules: CommitteeRules,
    epoch: u64,
    validators: Vec<ValidatorRecord>,
    positions: Vec<StakePositionRecord>,
) -> Result<ActiveCommittee, EpochSnapshotError> {
    derive_committee_with_attendance(
        committee_rules,
        epoch,
        &SnapshotAttendanceEligibility::unrestricted(),
        validators,
        positions,
    )
}

pub(in crate::pos) fn derive_committee_with_attendance(
    committee_rules: CommitteeRules,
    epoch: u64,
    attendance: &SnapshotAttendanceEligibility,
    validators: Vec<ValidatorRecord>,
    positions: Vec<StakePositionRecord>,
) -> Result<ActiveCommittee, EpochSnapshotError> {
    let CommitteeRules {
        chain_id,
        protocol_version,
        committee_limits,
        max_positions_per_validator,
        heartbeat_grace_epochs,
    } = committee_rules;
    let mut validator_by_id = BTreeMap::new();
    for validator in validators {
        if validator_by_id
            .insert(validator.validator_id(), validator)
            .is_some()
        {
            return Err(EpochSnapshotError::DuplicateValidator);
        }
    }

    if max_positions_per_validator == 0 {
        return Err(EpochSnapshotError::PositionCapacity);
    }

    let mut self_bonds = BTreeMap::new();
    let mut live_position_count = BTreeMap::<Hash384, u32>::new();
    let mut eligible_weight = BTreeMap::<Hash384, u128>::new();
    for position in positions {
        let Some(validator) = validator_by_id.get(&position.validator_id()) else {
            if position.can_outlive_validator() {
                continue;
            }
            return Err(EpochSnapshotError::DanglingPosition);
        };
        if position.validator_generation() != validator.penalty_generation() {
            return Err(EpochSnapshotError::PositionGeneration);
        }
        if position.kind() == StakePositionKind::SelfBond
            && (position.position_id() != validator.self_bond_position_id()
                || self_bonds
                    .insert(position.validator_id(), position)
                    .is_some())
        {
            return Err(EpochSnapshotError::InvalidSelfBond);
        }
        let count = live_position_count
            .entry(position.validator_id())
            .or_default();
        *count = count
            .checked_add(1)
            .ok_or(EpochSnapshotError::PositionCountOverflow)?;
        if validator.is_active_for_epoch(epoch, heartbeat_grace_epochs)
            && attendance.allows(validator.validator_id())
            && position.lifecycle() == StakePositionLifecycle::Bonded
        {
            let total = eligible_weight.entry(position.validator_id()).or_default();
            *total = total
                .checked_add(position.principal_atoms())
                .ok_or(EpochSnapshotError::WeightOverflow)?;
        }
    }

    for validator in validator_by_id.values() {
        let count = live_position_count
            .get(&validator.validator_id())
            .copied()
            .unwrap_or_default();
        if count != validator.live_position_count() {
            return Err(EpochSnapshotError::PositionCountMismatch);
        }
        if count > max_positions_per_validator {
            return Err(EpochSnapshotError::PositionCapacity);
        }
        let Some(self_bond) = self_bonds.get(&validator.validator_id()) else {
            return Err(EpochSnapshotError::MissingSelfBond);
        };
        if self_bond.kind() != StakePositionKind::SelfBond
            || self_bond.position_id() != validator.self_bond_position_id()
            || self_bond.owner_lock() != validator.owner_lock()
        {
            return Err(EpochSnapshotError::InvalidSelfBond);
        }
        if validator.lifecycle() == ValidatorLifecycle::Eligible
            && self_bond.lifecycle() != StakePositionLifecycle::Bonded
        {
            return Err(EpochSnapshotError::InvalidSelfBond);
        }
    }

    let mut active = eligible_weight
        .into_iter()
        .map(|(validator_id, weight)| {
            let validator = validator_by_id
                .get(&validator_id)
                .expect("eligible weights are derived from the registry");
            Ok(ActiveValidator {
                validator_id,
                consensus_public_key: *validator.consensus_public_key_for_epoch(epoch)?,
                endpoint: validator.endpoint_for_epoch(epoch)?.clone(),
                weight,
            })
        })
        .collect::<Result<Vec<_>, EpochSnapshotError>>()?;
    active.sort_unstable_by(|left, right| {
        right
            .weight
            .cmp(&left.weight)
            .then_with(|| left.validator_id.cmp(&right.validator_id))
    });
    let mut unique_keys = BTreeSet::new();
    active.retain(|member| unique_keys.insert(member.consensus_public_key));
    let total_eligible_weight = active.iter().try_fold(0_u128, |total, member| {
        total
            .checked_add(member.weight)
            .ok_or(EpochSnapshotError::WeightOverflow)
    })?;
    active.truncate(
        usize::try_from(committee_limits.max_active_validators)
            .map_err(|_| EpochSnapshotError::Limits)?,
    );
    ActiveCommittee::new(
        chain_id,
        protocol_version,
        total_eligible_weight,
        active,
        committee_limits,
    )
    .map_err(EpochSnapshotError::from)
}

/// Cross-checks validator indexes against the global stake map; snapshot and recovery only.
pub(in crate::pos) fn validate_position_indexes<P: NodeReader>(
    position_reader: &P,
    validators: &[ValidatorRecord],
    positions: &[StakePositionRecord],
    max_positions_per_validator: u32,
) -> Result<(), EpochSnapshotError> {
    if max_positions_per_validator == 0 {
        return Err(EpochSnapshotError::PositionCapacity);
    }
    let mut validator_by_id = BTreeMap::new();
    for validator in validators {
        if validator_by_id
            .insert(validator.validator_id(), validator)
            .is_some()
        {
            return Err(EpochSnapshotError::DuplicateValidator);
        }
    }
    let mut position_by_id = BTreeMap::new();
    for position in positions {
        if position_by_id
            .insert(position.position_id(), position)
            .is_some()
        {
            return Err(EpochSnapshotError::PositionIndexMismatch);
        }
    }

    let mut indexed = std::collections::BTreeSet::new();
    for validator in validators {
        if validator.live_position_count() > max_positions_per_validator {
            return Err(EpochSnapshotError::PositionCapacity);
        }
        let index = ValidatorPositionIndex::from_root(
            validator.validator_id(),
            validator.live_position_index_root(),
        );
        let position_ids = index.position_ids(
            position_reader,
            validator_position_walk_limits(max_positions_per_validator)?,
        )?;
        if position_ids.len() != validator.live_position_count() as usize
            || !position_ids.contains(&validator.self_bond_position_id())
        {
            return Err(EpochSnapshotError::PositionIndexMismatch);
        }
        for position_id in position_ids {
            let position = position_by_id
                .get(&position_id)
                .ok_or(EpochSnapshotError::PositionIndexMismatch)?;
            if position.validator_id() != validator.validator_id()
                || position.validator_generation() != validator.penalty_generation()
                || (position_id == validator.self_bond_position_id()
                    && (position.kind() != StakePositionKind::SelfBond
                        || position.owner_lock() != validator.owner_lock()))
                || (position_id != validator.self_bond_position_id()
                    && position.kind() != StakePositionKind::Delegated)
                || !indexed.insert(position_id)
            {
                return Err(EpochSnapshotError::PositionIndexMismatch);
            }
        }
    }
    for position in positions {
        if !validator_by_id.contains_key(&position.validator_id()) {
            if position.can_outlive_validator() {
                continue;
            }
            return Err(EpochSnapshotError::DanglingPosition);
        }
        if !indexed.contains(&position.position_id()) {
            return Err(EpochSnapshotError::PositionIndexMismatch);
        }
    }
    Ok(())
}
