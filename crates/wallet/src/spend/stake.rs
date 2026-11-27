use super::*;

pub const fn withdraw(position: Hash384, nonce: u64) -> NativeOperation {
    NativeOperation::Withdraw {
        position_id: position,
        expected_position_nonce: nonce,
    }
}

pub const fn heartbeat(
    validator: Hash384,
    consensus_key_version: u64,
    heartbeat_epoch: u64,
) -> NativeOperation {
    NativeOperation::Heartbeat {
        validator_id: validator,
        expected_consensus_key_version: consensus_key_version,
        expected_heartbeat_epoch: heartbeat_epoch,
    }
}

pub(super) fn total(coins: &[Coin]) -> Result<u128, SpendError> {
    coins
        .iter()
        .try_fold(0_u128, |sum, coin| checked_add(sum, coin.amount))
}

pub(super) fn checked_add(left: u128, right: u128) -> Result<u128, SpendError> {
    left.checked_add(right).ok_or(SpendError::Arithmetic)
}

pub(super) fn fee_for_mass(mass: u64, rate: u128) -> Result<u128, SpendError> {
    u128::from(mass)
        .checked_mul(rate)
        .ok_or(SpendError::Arithmetic)
}

pub(super) fn body(
    rules: &Rules,
    request: &Request<'_>,
    inputs: &[Coin],
    outputs: Vec<TxOutput>,
) -> Result<TransactionBody, SpendError> {
    let mut points = inputs.iter().map(|coin| coin.outpoint).collect::<Vec<_>>();
    points.sort_unstable();
    let payload = if request.payload.is_empty() {
        OpaquePayload::empty()
    } else {
        OpaquePayload::new(request.payload.clone())
            .map_err(|_| SpendError::Payload(rules.max_payload))?
    };
    let kind = request
        .operation
        .as_ref()
        .map_or(TransactionType::Payment, NativeOperation::transaction_type);
    let valid_until = request
        .valid_from
        .checked_add(rules.validity_cuts)
        .ok_or(SpendError::Arithmetic)?;
    Ok(TransactionBody::with_payload(
        rules.protocol_version,
        rules.chain_id,
        rules.rules_hash,
        kind,
        request.valid_from,
        valid_until,
        points,
        outputs,
        payload,
        request.operation.clone(),
        rules.limits,
    )?)
}

pub(super) fn mass(
    rules: &Rules,
    body: &TransactionBody,
    input_witness_profiles: &[WitnessProfile],
) -> Result<u64, SpendError> {
    if input_witness_profiles.len() != body.inputs().len() {
        return Err(SpendError::Mass);
    }
    let mut witnesses = input_witness_profiles
        .iter()
        .map(|profile| {
            witness(
                *profile,
                [0; MLDSA65_PUBLIC_KEY_BYTES],
                [0; MLDSA65_SIGNATURE_BYTES],
            )
        })
        .collect::<Vec<_>>();
    let authorities = operation_authority_count(body.transaction_type()) as usize;
    witnesses.extend(
        (0..authorities)
            .map(|_| Witness::inline([0; MLDSA65_PUBLIC_KEY_BYTES], [0; MLDSA65_SIGNATURE_BYTES])),
    );
    let transaction = WireTransaction::new(body.clone(), witnesses, rules.limits)?;
    let mass = rules
        .mass
        .mass(&transaction)
        .map_err(|_| SpendError::Mass)?;
    if mass > rules.max_mass {
        return Err(SpendError::TooHeavy);
    }
    Ok(mass)
}

pub(super) fn input_witness_profiles(
    inputs: &[Coin],
    registered_locks: &BTreeSet<SpendLock>,
) -> Vec<WitnessProfile> {
    inputs
        .iter()
        .map(|coin| {
            if registered_locks.contains(&coin.lock) {
                WitnessProfile::Referenced
            } else {
                WitnessProfile::Inline
            }
        })
        .collect()
}

pub(super) fn witness(
    profile: WitnessProfile,
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    signature: [u8; MLDSA65_SIGNATURE_BYTES],
) -> Witness {
    match profile {
        WitnessProfile::Inline => Witness::inline(public_key, signature),
        WitnessProfile::Referenced => Witness::referenced(signature),
    }
}

pub(super) fn validate_plan_layout(plan: &Plan) -> Result<(), SpendError> {
    if plan.input_witness_profiles.len() != plan.inputs.len()
        || plan.body.inputs().len() != plan.inputs.len()
        || plan
            .body
            .inputs()
            .iter()
            .zip(&plan.inputs)
            .any(|(outpoint, coin)| *outpoint != coin.outpoint)
    {
        return Err(SpendError::Verification);
    }
    Ok(())
}

pub(super) fn validate_heartbeat_plan(plan: &Plan, fee_lock: SpendLock) -> Result<(), SpendError> {
    validate_plan_layout(plan)?;
    if plan.body.transaction_type() != TransactionType::Heartbeat
        || !matches!(
            plan.body.operation(),
            Some(NativeOperation::Heartbeat { .. })
        )
        || !moves_no_stake(plan)
    {
        return Err(SpendError::HeartbeatOperation);
    }
    validate_fee_key_spend(plan, fee_lock)
}

pub(super) fn validate_evidence_plan(plan: &Plan, fee_lock: SpendLock) -> Result<(), SpendError> {
    validate_plan_layout(plan)?;
    if plan.body.transaction_type() != TransactionType::Evidence
        || !matches!(
            plan.body.operation(),
            Some(NativeOperation::Evidence { .. })
        )
        || !moves_no_stake(plan)
    {
        return Err(SpendError::EvidenceOperation);
    }
    validate_fee_key_spend(plan, fee_lock)
}

fn moves_no_stake(plan: &Plan) -> bool {
    plan.body.payload().is_empty() && plan.reserved == 0 && plan.released == 0
}

fn validate_fee_key_spend(plan: &Plan, fee_lock: SpendLock) -> Result<(), SpendError> {
    if plan.inputs.iter().any(|coin| coin.lock != fee_lock)
        || plan
            .body
            .outputs()
            .iter()
            .any(|output| output.lock != fee_lock)
    {
        return Err(SpendError::HeartbeatFeeKey);
    }
    if plan
        .input_witness_profiles
        .iter()
        .any(|profile| matches!(profile, WitnessProfile::Referenced))
    {
        return Err(SpendError::HeartbeatReferencedWitness);
    }
    Ok(())
}

pub(super) fn validate_reserve_kept(
    plan: &Plan,
    fee_lock: SpendLock,
    reserve: HeartbeatFeeCoin,
) -> Result<(), SpendError> {
    if plan.inputs.len() != 1
        || plan.inputs[0].outpoint != reserve.outpoint
        || plan.inputs[0].amount != reserve.amount
        || plan.body.outputs().len() != 1
        || plan.body.outputs()[0].lock != fee_lock
    {
        return Err(SpendError::HeartbeatReserve);
    }
    Ok(())
}

pub(super) fn finish_signed(
    rules: &Rules,
    plan: &Plan,
    witnesses: Vec<Witness>,
    resolver: &dyn Mldsa65KeyResolver,
    target: Option<OperationAuthorityTarget>,
) -> Result<Signed, SpendError> {
    let authority_count = usize::try_from(operation_authority_count(plan.body.transaction_type()))
        .map_err(|_| SpendError::Verification)?;
    if witnesses.len() != plan.inputs.len() + authority_count {
        return Err(SpendError::Verification);
    }
    let transaction = WireTransaction::new(plan.body.clone(), witnesses, rules.limits)?;
    let anchors = plan
        .inputs
        .iter()
        .map(|coin| AnchorInput {
            amount: coin.amount,
            lock: coin.lock,
        })
        .collect::<Vec<_>>();
    verify_input_authorizations_with_resolver(&transaction, &anchors, resolver)
        .map_err(|_| SpendError::Verification)?;
    if plan.body.operation().is_some() {
        verify_operation_authorizations(&transaction, target)
            .map_err(|_| SpendError::Verification)?;
    }
    let mass = rules
        .mass
        .mass(&transaction)
        .map_err(|_| SpendError::Mass)?;
    if mass != plan.mass {
        return Err(SpendError::Verification);
    }
    Ok(Signed {
        bytes: transaction.canonical_bytes(),
        id: transaction.transaction_id(),
        transaction,
        mass,
    })
}

pub(super) fn sign_key(
    key: &MlDsa65KeygenSeed,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; MLDSA65_SIGNATURE_BYTES], SpendError> {
    let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    OsRng.fill_bytes(&mut randomness);
    let signature = key.sign(message, context, randomness);
    randomness.zeroize();
    signature
        .map(|signature| signature.to_bytes())
        .map_err(|_| SpendError::Verification)
}

pub(super) struct LocalKeyResolver(pub(super) BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl Mldsa65KeyResolver for LocalKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0.get(&lock).copied()
    }
}

pub(super) fn local_key_resolver(
    wallet: &Wallet,
    inputs: &[Coin],
) -> Result<LocalKeyResolver, SpendError> {
    let mut keys = BTreeMap::new();
    for coin in inputs {
        let key = wallet.public_key_at(coin.path)?.to_bytes();
        if SpendLock::for_mldsa65(&key) != coin.lock {
            return Err(SpendError::Verification);
        }
        match keys.insert(coin.lock, key) {
            Some(existing) if existing != key => return Err(SpendError::Verification),
            _ => {}
        }
    }
    Ok(LocalKeyResolver(keys))
}

pub(super) fn single_key_resolver(
    lock: SpendLock,
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> LocalKeyResolver {
    LocalKeyResolver(BTreeMap::from([(lock, public_key)]))
}

pub(super) const fn operation_owner_role(kind: TransactionType) -> Option<u8> {
    match kind {
        TransactionType::Register
        | TransactionType::Exit
        | TransactionType::Rotate
        | TransactionType::Endpoint
        | TransactionType::Commission => Some(0),
        TransactionType::Bond
        | TransactionType::Unbond
        | TransactionType::Withdraw
        | TransactionType::RewardLock => Some(1),
        TransactionType::Payment
        | TransactionType::Evidence
        | TransactionType::Heartbeat
        | TransactionType::PrivateEnter
        | TransactionType::PrivateRegister => None,
    }
}

pub(super) const fn operation_target(
    kind: TransactionType,
    owner: SpendLock,
) -> Option<OperationAuthorityTarget> {
    match kind {
        TransactionType::Exit
        | TransactionType::Rotate
        | TransactionType::Endpoint
        | TransactionType::Commission => Some(OperationAuthorityTarget::Registry(owner)),
        TransactionType::Unbond | TransactionType::Withdraw | TransactionType::RewardLock => {
            Some(OperationAuthorityTarget::Position(owner))
        }
        _ => None,
    }
}
