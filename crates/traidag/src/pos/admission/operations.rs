use super::*;

pub(super) fn verify_operation_authorization<K: KeyRegistryNodeReader>(
    transaction: &WireTransaction,
    target: Option<OperationAuthorityTarget>,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    input_records: &[KeyRegistryRecord],
) -> Result<Vec<KeyRegistryRecord>, StakeAdmissionError> {
    let operation = transaction
        .body()
        .operation()
        .ok_or(OperationAuthorizationError::NotNativeOperation)?;
    let mut resolver = OperationKeyResolver::default();
    for record in input_records {
        resolver.insert(record.clone());
    }
    for lock in operation_authority_locks(operation, target) {
        if let Some(record) = key_registry
            .get(key_registry_reader, lock)
            .map_err(PaymentError::from)?
        {
            resolver.insert(record);
        }
    }

    verify_operation_authorizations_with_resolver(transaction, target, &resolver)?;
    collect_operation_key_records(
        transaction,
        key_registry,
        key_registry_reader,
        input_records,
    )
}

pub(super) fn operation_authority_locks(
    operation: &NativeOperation,
    target: Option<OperationAuthorityTarget>,
) -> Vec<SpendLock> {
    match operation {
        NativeOperation::Register {
            owner_lock,
            consensus_public_key,
            ..
        } => vec![*owner_lock, SpendLock::for_mldsa65(consensus_public_key)],
        NativeOperation::Bond { owner_lock, .. } => vec![*owner_lock],
        NativeOperation::Exit { .. } | NativeOperation::Commission { .. } => {
            registry_target_lock(target).into_iter().collect()
        }
        NativeOperation::Rotate {
            new_consensus_public_key,
            ..
        }
        | NativeOperation::Endpoint {
            consensus_public_key: new_consensus_public_key,
            ..
        } => {
            let mut locks: Vec<_> = registry_target_lock(target).into_iter().collect();
            locks.push(SpendLock::for_mldsa65(new_consensus_public_key));
            locks
        }
        NativeOperation::Unbond { .. }
        | NativeOperation::Withdraw { .. }
        | NativeOperation::RewardLock { .. } => target
            .and_then(|target| match target {
                OperationAuthorityTarget::Position(lock) => Some(lock),
                OperationAuthorityTarget::Registry(_)
                | OperationAuthorityTarget::ValidatorConsensus(_) => None,
            })
            .into_iter()
            .collect(),
        NativeOperation::Heartbeat { .. } => target
            .and_then(|target| match target {
                OperationAuthorityTarget::ValidatorConsensus(public_key) => {
                    Some(SpendLock::for_mldsa65(&public_key))
                }
                OperationAuthorityTarget::Registry(_) | OperationAuthorityTarget::Position(_) => {
                    None
                }
            })
            .into_iter()
            .collect(),
        NativeOperation::Evidence { .. }
        | NativeOperation::PrivateEnter { .. }
        | NativeOperation::PrivateRegister { .. } => Vec::new(),
    }
}

fn registry_target_lock(target: Option<OperationAuthorityTarget>) -> Option<SpendLock> {
    match target {
        Some(OperationAuthorityTarget::Registry(lock)) => Some(lock),
        Some(OperationAuthorityTarget::Position(_))
        | Some(OperationAuthorityTarget::ValidatorConsensus(_))
        | None => None,
    }
}

fn collect_operation_key_records<K: KeyRegistryNodeReader>(
    transaction: &WireTransaction,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    input_records: &[KeyRegistryRecord],
) -> Result<Vec<KeyRegistryRecord>, StakeAdmissionError> {
    let mut known = BTreeMap::new();
    for record in input_records {
        known.insert(record.lock(), record.clone());
    }
    let mut operation_records = Vec::new();
    for witness in transaction
        .witnesses()
        .iter()
        .skip(transaction.body().inputs().len())
    {
        let Some(public_key) = witness.inline_public_key() else {
            continue;
        };
        let record = KeyRegistryRecord::new(*public_key);
        if let Some(existing) = key_registry
            .get(key_registry_reader, record.lock())
            .map_err(PaymentError::from)?
        {
            if existing != record {
                return Err(PaymentError::KeyRegistry(crate::KeyRegistryError::KeyConflict).into());
            }
            continue;
        }
        match known.entry(record.lock()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(record.clone());
                operation_records.push(record);
            }
            std::collections::btree_map::Entry::Occupied(entry) if entry.get() == &record => {}
            std::collections::btree_map::Entry::Occupied(_) => {
                return Err(PaymentError::KeyRegistry(crate::KeyRegistryError::KeyConflict).into());
            }
        }
    }
    Ok(operation_records)
}

#[derive(Default)]
pub(super) struct OperationKeyResolver {
    pub(super) records: BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>,
}

impl OperationKeyResolver {
    pub(super) fn insert(&mut self, record: KeyRegistryRecord) {
        self.records.insert(record.lock(), *record.public_key());
    }
}

impl Mldsa65KeyResolver for OperationKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.records.get(&lock).copied()
    }
}

pub(super) fn operation_terms<V: NodeReader, P: NodeReader>(
    operation: &NativeOperation,
    chain_id: Hash384,
    transaction_id: Hash384,
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
) -> Result<(Option<OperationAuthorityTarget>, u128, u128), StakeAdmissionError> {
    match operation {
        NativeOperation::Register {
            self_bond_amount,
            endpoint,
            ..
        } => {
            let validator_id = validator_id(chain_id, transaction_id);
            let position_id = stake_position_id(chain_id, transaction_id, 0);
            if state.validator(validator_reader, validator_id)?.is_some() {
                return Err(StakeAdmissionError::DuplicateValidator);
            }
            if state.position(position_reader, position_id)?.is_some() {
                return Err(StakeAdmissionError::DuplicatePosition);
            }
            if endpoint_is_reserved(state, validator_reader, endpoint, None)? {
                return Err(StakeAdmissionError::DuplicateValidatorEndpoint);
            }
            Ok((None, *self_bond_amount, 0))
        }
        NativeOperation::Bond {
            validator_id,
            amount,
            ..
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.lifecycle() != ValidatorLifecycle::Eligible {
                return Err(StakeAdmissionError::ValidatorUnavailable);
            }
            let position_id = stake_position_id(chain_id, transaction_id, 0);
            if state.position(position_reader, position_id)?.is_some() {
                return Err(StakeAdmissionError::DuplicatePosition);
            }
            Ok((None, *amount, 0))
        }
        NativeOperation::Exit {
            validator_id,
            expected_owner_nonce,
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.owner_nonce() != *expected_owner_nonce {
                return Err(StakeAdmissionError::OwnerNonceMismatch);
            }
            Ok((
                Some(OperationAuthorityTarget::Registry(validator.owner_lock())),
                0,
                0,
            ))
        }
        NativeOperation::Commission {
            validator_id,
            expected_owner_nonce,
            ..
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.owner_nonce() != *expected_owner_nonce {
                return Err(StakeAdmissionError::OwnerNonceMismatch);
            }
            Ok((
                Some(OperationAuthorityTarget::Registry(validator.owner_lock())),
                0,
                0,
            ))
        }
        NativeOperation::Rotate {
            validator_id,
            expected_owner_nonce,
            endpoint,
            ..
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.owner_nonce() != *expected_owner_nonce {
                return Err(StakeAdmissionError::OwnerNonceMismatch);
            }
            if endpoint_is_reserved(state, validator_reader, endpoint, Some(*validator_id))? {
                return Err(StakeAdmissionError::DuplicateValidatorEndpoint);
            }
            Ok((
                Some(OperationAuthorityTarget::Registry(validator.owner_lock())),
                0,
                0,
            ))
        }
        NativeOperation::Endpoint {
            validator_id,
            expected_owner_nonce,
            expected_consensus_key_version,
            consensus_public_key,
            endpoint,
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.owner_nonce() != *expected_owner_nonce {
                return Err(StakeAdmissionError::OwnerNonceMismatch);
            }
            if validator.consensus_key_version() != *expected_consensus_key_version {
                return Err(StakeAdmissionError::ConsensusKeyVersionMismatch);
            }
            if validator.consensus_public_key() != consensus_public_key {
                return Err(StakeAdmissionError::ConsensusPublicKeyMismatch);
            }
            if endpoint_is_reserved(state, validator_reader, endpoint, Some(*validator_id))? {
                return Err(StakeAdmissionError::DuplicateValidatorEndpoint);
            }
            Ok((
                Some(OperationAuthorityTarget::Registry(validator.owner_lock())),
                0,
                0,
            ))
        }
        NativeOperation::Unbond {
            position_id,
            expected_position_nonce,
        }
        | NativeOperation::RewardLock {
            position_id,
            expected_position_nonce,
            ..
        } => {
            let position = state
                .position(position_reader, *position_id)?
                .ok_or(StakeAdmissionError::MissingPosition)?;
            if position.position_nonce() != *expected_position_nonce {
                return Err(StakeAdmissionError::PositionNonceMismatch);
            }
            Ok((
                Some(OperationAuthorityTarget::Position(position.owner_lock())),
                0,
                0,
            ))
        }
        NativeOperation::Withdraw {
            position_id,
            expected_position_nonce,
        } => {
            let position = state
                .position(position_reader, *position_id)?
                .ok_or(StakeAdmissionError::MissingPosition)?;
            if position.position_nonce() != *expected_position_nonce {
                return Err(StakeAdmissionError::PositionNonceMismatch);
            }
            Ok((
                Some(OperationAuthorityTarget::Position(position.owner_lock())),
                0,
                position.principal_atoms(),
            ))
        }
        NativeOperation::Heartbeat {
            validator_id,
            expected_consensus_key_version,
            expected_heartbeat_epoch,
        } => {
            let validator = state
                .validator(validator_reader, *validator_id)?
                .ok_or(StakeAdmissionError::MissingValidator)?;
            if validator.lifecycle() != ValidatorLifecycle::Eligible {
                return Err(StakeAdmissionError::ValidatorUnavailable);
            }
            if validator.consensus_key_version() != *expected_consensus_key_version {
                return Err(StakeAdmissionError::ConsensusKeyVersionMismatch);
            }
            if validator.last_heartbeat_epoch() != *expected_heartbeat_epoch {
                return Err(StakeAdmissionError::HeartbeatEpochMismatch);
            }
            Ok((
                Some(OperationAuthorityTarget::ValidatorConsensus(
                    *validator.consensus_public_key(),
                )),
                0,
                0,
            ))
        }
        NativeOperation::Evidence { .. } => Ok((None, 0, 0)),
        NativeOperation::PrivateEnter { .. } | NativeOperation::PrivateRegister { .. } => {
            Err(StakeAdmissionError::PrivateEnterTransaction)
        }
    }
}

pub(super) fn endpoint_is_reserved<V: NodeReader>(
    state: &PosState,
    validator_reader: &V,
    endpoint: &ValidatorOverlayEndpoint,
    except_validator: Option<Hash384>,
) -> Result<bool, StakeAdmissionError> {
    let max_records = tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS as usize;
    let limits = crate::patricia::WalkLimits::new(max_records * 4 + 1, max_records);
    let validators = state.validator_records(validator_reader, limits)?;
    Ok(validators.into_iter().any(|validator| {
        if Some(validator.validator_id()) == except_validator {
            return false;
        }
        validator.endpoint().peer_id() == endpoint.peer_id()
            || validator.endpoint().node_auth_identity() == endpoint.node_auth_identity()
            || validator.pending_consensus_key().is_some_and(|pending| {
                pending.endpoint().peer_id() == endpoint.peer_id()
                    || pending.endpoint().node_auth_identity() == endpoint.node_auth_identity()
            })
            || validator.pending_endpoint().is_some_and(|pending| {
                pending.endpoint().peer_id() == endpoint.peer_id()
                    || pending.endpoint().node_auth_identity() == endpoint.node_auth_identity()
            })
    }))
}
