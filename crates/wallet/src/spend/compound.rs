use super::*;

pub(super) fn rounds(
    rules: &Rules,
    request: &Request<'_>,
    registered_locks: &BTreeSet<SpendLock>,
    without_change: bool,
) -> Result<Plan, SpendError> {
    rounds_from_source(rules, request, registered_locks, without_change, None)
}

pub(super) fn rounds_from_source(
    rules: &Rules,
    request: &Request<'_>,
    registered_locks: &BTreeSet<SpendLock>,
    without_change: bool,
    source: Option<&dyn CoinSource>,
) -> Result<Plan, SpendError> {
    let paid = request
        .payments
        .iter()
        .try_fold(0_u128, |total, output| checked_add(total, output.amount))?;
    let authorities = request.operation.as_ref().map_or(0, |operation| {
        operation_authority_count(operation.transaction_type())
    });
    let mut limit = rules.input_limit(authorities);
    let filling = match request.policy {
        FeePolicy::PerMass(rate)
            if request.sweep.is_none()
                && request.operation.is_none()
                && !request.subtract_fee
                && !without_change =>
        {
            Some(input_fees(rules, request.change, request.valid_from, rate)?)
        }
        _ => None,
    };
    'limits: loop {
        let mut fee = 0_u128;
        for _ in 0..MAX_FEE_ROUNDS {
            let (mut inputs, outputs) = match request.sweep {
                Some(destination) => {
                    let inputs = match source {
                        Some(source) => source::first(source, limit)?,
                        None => request
                            .coins
                            .iter()
                            .take(limit)
                            .copied()
                            .collect::<Vec<_>>(),
                    };
                    let total = checked_add(total(&inputs)?, request.released)?;
                    let required = checked_add(request.reserved, fee)?;
                    let spare = total
                        .checked_sub(required)
                        .filter(|spare| *spare > 0)
                        .ok_or(SpendError::Insufficient {
                            available: total,
                            required: fee,
                        })?;
                    (
                        inputs,
                        vec![TxOutput {
                            amount: spare,
                            lock: destination,
                        }],
                    )
                }
                None => {
                    let charged = if request.subtract_fee { 0 } else { fee };
                    let required = checked_add(checked_add(paid, request.reserved)?, charged)?;
                    let need = if request.released >= required {
                        1
                    } else {
                        required - request.released
                    };
                    let mut inputs = match source {
                        Some(source) => source::select(source, need, limit, registered_locks)?,
                        None => select(request.coins, need, limit, registered_locks)?,
                    };
                    if let Some(fees) = filling {
                        inputs = match source {
                            Some(source) => {
                                source::fill(source, inputs, limit, registered_locks, fees)?
                            }
                            None => fill(inputs, request.coins, limit, registered_locks, fees),
                        };
                    }
                    let available = checked_add(total(&inputs)?, request.released)?;
                    let change = available
                        .checked_sub(required)
                        .ok_or(SpendError::Arithmetic)?;
                    let mut outputs = if request.subtract_fee {
                        deduct(&request.payments, fee)?
                    } else {
                        request.payments.clone()
                    };
                    if change > 0 && !without_change {
                        outputs.push(TxOutput {
                            amount: change,
                            lock: request.change,
                        });
                    }
                    (inputs, outputs)
                }
            };
            if !u32::try_from(outputs.len()).is_ok_and(|count| count <= rules.limits.max_outputs) {
                return Err(SpendError::TooManyOutputs);
            }
            inputs.sort_by_key(|coin| coin.outpoint);
            let input_witness_profiles = input_witness_profiles(&inputs, registered_locks);
            let body = body(rules, request, &inputs, outputs)?;
            let mass = match mass(rules, &body, &input_witness_profiles) {
                // An oversized transaction may fit with fewer, larger inputs.
                // Consolidate if needed. A sweep keeps the specified inputs.
                Err(SpendError::Transaction(TransactionError::WireTooLarge))
                    if inputs.len() > 1 && request.sweep.is_none() =>
                {
                    limit = inputs.len() - 1;
                    continue 'limits;
                }
                mass => mass?,
            };
            let minimum = fee_for_mass(mass, rules.minimum_fee_per_mass)?;
            let needed = match request.policy {
                FeePolicy::Total(fee) if fee < minimum => {
                    return Err(SpendError::FeeTooLow { minimum });
                }
                FeePolicy::Total(fee) => fee,
                FeePolicy::PerMass(rate) => fee_for_mass(mass, rate)?.max(minimum),
            };
            let paying = if without_change {
                checked_add(total(&inputs)?, request.released)?
                    .checked_sub(checked_add(paid, request.reserved)?)
                    .ok_or(SpendError::Arithmetic)?
            } else {
                fee
            };
            if needed <= paying {
                if without_change && paying - needed > needed {
                    return Err(SpendError::Insufficient {
                        available: paying,
                        required: needed,
                    });
                }
                return Ok(Plan {
                    body,
                    inputs,
                    fee: paying,
                    mass,
                    reserved: request.reserved,
                    released: request.released,
                    input_witness_profiles,
                });
            }
            fee = needed;
        }
        return Err(SpendError::Unsettled);
    }
}

/// Equal shares, the remainder from the first payments; every payment has to keep an amount.
fn deduct(payments: &[TxOutput], fee: u128) -> Result<Vec<TxOutput>, SpendError> {
    let count = u128::try_from(payments.len()).map_err(|_| SpendError::Arithmetic)?;
    if count == 0 {
        return Err(SpendError::FeeAbovePayment);
    }
    let (share, mut remainder) = (fee / count, fee % count);
    payments
        .iter()
        .map(|payment| {
            let carried = share + u128::from(remainder > 0);
            remainder = remainder.saturating_sub(1);
            let amount = payment
                .amount
                .checked_sub(carried)
                .filter(|amount| *amount > 0)
                .ok_or(SpendError::FeeAbovePayment)?;
            Ok(TxOutput {
                amount,
                lock: payment.lock,
            })
        })
        .collect()
}

pub fn compound(
    rules: &Rules,
    coins: &[Coin],
    destination: SpendLock,
    policy: FeePolicy,
    valid_from: u64,
) -> Result<(Vec<Plan>, usize), SpendError> {
    compound_with_registered_locks(
        rules,
        coins,
        destination,
        policy,
        valid_from,
        &BTreeSet::new(),
    )
}

/// A bounded group of consolidation transactions.
pub struct CompoundBatch {
    pub plans: Vec<Plan>,
    /// Outputs that cannot pay their own consolidation fee.
    pub skipped: usize,
    /// More eligible outputs remain after the transaction cap.
    pub deferred: bool,
}

pub fn compound_with_registered_locks(
    rules: &Rules,
    coins: &[Coin],
    destination: SpendLock,
    policy: FeePolicy,
    valid_from: u64,
    registered_locks: &BTreeSet<SpendLock>,
) -> Result<(Vec<Plan>, usize), SpendError> {
    let batch = compound_with_registered_locks_limited(
        rules,
        coins,
        destination,
        policy,
        valid_from,
        registered_locks,
        usize::MAX,
        1,
    )?;
    Ok((batch.plans, batch.skipped))
}

/// Plans at most `max_plans` consolidations. `minimum_inputs` leaves single-input transfers out
/// of a self-consolidation run.
#[allow(clippy::too_many_arguments)]
pub fn compound_with_registered_locks_limited(
    rules: &Rules,
    coins: &[Coin],
    destination: SpendLock,
    policy: FeePolicy,
    valid_from: u64,
    registered_locks: &BTreeSet<SpendLock>,
    max_plans: usize,
    minimum_inputs: usize,
) -> Result<CompoundBatch, SpendError> {
    let mut ordered = coins.to_vec();
    ordered.sort_by(|left, right| {
        left.amount
            .cmp(&right.amount)
            .then(left.outpoint.cmp(&right.outpoint))
    });
    let mut plans = Vec::new();
    let mut skipped = 0_usize;
    let input_limit = rules.input_limit(0);
    let minimum_inputs = minimum_inputs.max(1);
    // Use a window to take groups from both ends without shifting the remaining coins.
    let (mut start, mut end) = (0, ordered.len());

    while start < end && plans.len() < max_plans {
        let Some((planned, low_count, high_count)) = compound_next_group(
            rules,
            &ordered[start..end],
            input_limit,
            destination,
            policy,
            valid_from,
            registered_locks,
        )?
        else {
            break;
        };
        start += low_count;
        end = end
            .checked_sub(high_count)
            .expect("selected compound inputs remain present");
        if planned.inputs.len() < minimum_inputs {
            skipped = skipped
                .checked_add(planned.inputs.len())
                .ok_or(SpendError::Arithmetic)?;
        } else {
            plans.push(planned);
        }
    }

    let deferred = start < end && plans.len() == max_plans;
    if !deferred {
        skipped = skipped
            .checked_add(end - start)
            .ok_or(SpendError::Arithmetic)?;
    }
    if minimum_inputs > 1 {
        plans.sort_by_key(|plan| std::cmp::Reverse(plan.body.outputs()[0].amount));
    }
    Ok(CompoundBatch {
        plans,
        skipped,
        deferred,
    })
}

fn compound_next_group(
    rules: &Rules,
    ordered: &[Coin],
    input_limit: usize,
    destination: SpendLock,
    policy: FeePolicy,
    valid_from: u64,
    registered_locks: &BTreeSet<SpendLock>,
) -> Result<Option<(Plan, usize, usize)>, SpendError> {
    let maximum = ordered.len().min(input_limit);
    for inputs in (1..=maximum).rev() {
        let high_limit = if inputs == ordered.len() { 0 } else { inputs };
        for high_count in 0..=high_limit {
            let low_count = inputs - high_count;
            let mut coins = Vec::with_capacity(inputs);
            coins.extend_from_slice(&ordered[..low_count]);
            if high_count > 0 {
                coins.extend_from_slice(&ordered[ordered.len() - high_count..]);
            }
            let request = Request {
                coins: &coins,
                payments: Vec::new(),
                reserved: 0,
                released: 0,
                change: destination,
                policy,
                payload: Vec::new(),
                operation: None,
                valid_from,
                sweep: Some(destination),
                subtract_fee: false,
            };
            match plan_with_registered_locks(rules, &request, registered_locks) {
                Ok(planned) => return Ok(Some((planned, low_count, high_count))),
                Err(SpendError::Insufficient { .. } | SpendError::TooHeavy) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(None)
}

pub fn sign(
    rules: &Rules,
    plan: &Plan,
    wallet: &Wallet,
    owner: Option<(DerivationPath, SpendLock)>,
) -> Result<Signed, SpendError> {
    let signers = owner.map_or_else(OperationSigners::none, |(path, lock)| {
        OperationSigners::owner(path, lock)
    });
    sign_with_operation_signers(rules, plan, wallet, signers)
}

/// Signs the transaction of a private ENTER: `body` spends `coins` in their order, each input
/// with its key inline, so the frame needs no registered key.
pub fn sign_private_enter(
    body: TransactionBody,
    coins: &[Coin],
    wallet: &Wallet,
    limits: TransactionLimits,
) -> Result<WireTransaction, SpendError> {
    if body.transaction_type() != TransactionType::PrivateEnter {
        return Err(SpendError::Verification);
    }
    sign_private_inputs(body, coins, wallet, limits)
}

/// Signs the exact sponsor inputs and change of a reviewed, fee-capped registration plan.
pub fn sign_private_registration_funding(
    body: TransactionBody,
    coins: &[Coin],
    wallet: &Wallet,
    limits: TransactionLimits,
) -> Result<WireTransaction, SpendError> {
    if body.transaction_type() != TransactionType::PrivateRegister {
        return Err(SpendError::Verification);
    }
    sign_private_inputs(body, coins, wallet, limits)
}

fn sign_private_inputs(
    body: TransactionBody,
    coins: &[Coin],
    wallet: &Wallet,
    limits: TransactionLimits,
) -> Result<WireTransaction, SpendError> {
    if body.inputs().len() != coins.len()
        || body
            .inputs()
            .iter()
            .zip(coins)
            .any(|(outpoint, coin)| *outpoint != coin.outpoint)
    {
        return Err(SpendError::Verification);
    }
    let mut witnesses = Vec::with_capacity(coins.len());
    for (index, coin) in coins.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| SpendError::Verification)?;
        let message = body.spend_message(index, coin.amount, coin.lock)?;
        let (key, signature) =
            wallet.sign_at(coin.path, message.as_bytes(), SigningPurpose::Spend)?;
        if SpendLock::for_mldsa65(key.as_bytes()) != coin.lock {
            return Err(SpendError::Verification);
        }
        witnesses.push(Witness::inline(key.to_bytes(), signature));
    }
    Ok(WireTransaction::new(body, witnesses, limits)?)
}

pub fn sign_with_operation_signers(
    rules: &Rules,
    plan: &Plan,
    wallet: &Wallet,
    signers: OperationSigners,
) -> Result<Signed, SpendError> {
    let kind = plan.body.transaction_type();
    let authority_count =
        usize::try_from(operation_authority_count(kind)).map_err(|_| SpendError::Verification)?;
    let mut witnesses = Vec::with_capacity(plan.inputs.len() + authority_count);
    let mut keys = BTreeMap::new();
    validate_plan_layout(plan)?;
    for (index, (coin, profile)) in plan
        .inputs
        .iter()
        .zip(&plan.input_witness_profiles)
        .enumerate()
    {
        let index = u32::try_from(index).map_err(|_| SpendError::Verification)?;
        let message = plan.body.spend_message(index, coin.amount, coin.lock)?;
        let (key, signature) =
            wallet.sign_at(coin.path, message.as_bytes(), SigningPurpose::Spend)?;
        let key = key.to_bytes();
        if SpendLock::for_mldsa65(&key) != coin.lock {
            return Err(SpendError::Verification);
        }
        if keys
            .insert(coin.lock, key)
            .is_some_and(|existing| existing != key)
        {
            return Err(SpendError::Verification);
        }
        witnesses.push(witness(*profile, key, signature));
    }
    if let Some(role) = operation_owner_role(kind) {
        let (path, lock) = signers.owner.ok_or(SpendError::Verification)?;
        if wallet.lock_at(path)? != lock {
            return Err(SpendError::Verification);
        }
        let message = plan.body.operation_authorization_message(role);
        let (key, signature) =
            wallet.sign_at(path, message.as_bytes(), SigningPurpose::Operation)?;
        witnesses.push(Witness::inline(key.to_bytes(), signature));
    } else if signers.owner.is_some() {
        return Err(SpendError::Verification);
    }
    if let Some(expected_key) = plan
        .body
        .operation()
        .and_then(NativeOperation::possession_public_key)
    {
        let path = signers.possession.ok_or(SpendError::Verification)?;
        let message = plan.body.proof_of_possession_message();
        let (key, signature) =
            wallet.sign_at(path, message.as_bytes(), SigningPurpose::Possession)?;
        if key.as_bytes() != expected_key {
            return Err(SpendError::Verification);
        }
        witnesses.push(Witness::inline(key.to_bytes(), signature));
    } else if signers.possession.is_some() {
        return Err(SpendError::Verification);
    }
    let mut validator_key = None;
    if kind == TransactionType::Heartbeat {
        let path = signers.validator.ok_or(SpendError::Verification)?;
        let message = plan.body.validator_heartbeat_message();
        let (key, signature) =
            wallet.sign_at(path, message.as_bytes(), SigningPurpose::Validator)?;
        validator_key = Some(key.to_bytes());
        witnesses.push(Witness::inline(key.to_bytes(), signature));
    } else if signers.validator.is_some() {
        return Err(SpendError::Verification);
    }
    if witnesses.len() != plan.inputs.len() + authority_count {
        return Err(SpendError::Verification);
    }
    let resolver = LocalKeyResolver(keys);
    let target = signers
        .owner
        .and_then(|(_, lock)| operation_target(kind, lock))
        .or_else(|| validator_key.map(OperationAuthorityTarget::ValidatorConsensus));
    finish_signed(rules, plan, witnesses, &resolver, target)
}

/// Plans a fee-only validator heartbeat from the dedicated hot fee key.
pub fn plan_heartbeat(
    rules: &Rules,
    fee_coin: HeartbeatFeeCoin,
    fee_key: &MlDsa65KeygenSeed,
    fee_rate_per_mass: u128,
    validator_id: Hash384,
    consensus_key_version: u64,
    heartbeat_epoch: u64,
) -> Result<Plan, SpendError> {
    let fee_lock = SpendLock::for_mldsa65(fee_key.public_key().as_bytes());
    let operation = heartbeat(validator_id, consensus_key_version, heartbeat_epoch);
    let planned = plan_from_fee_reserve(rules, fee_coin, fee_lock, fee_rate_per_mass, operation)?;
    validate_heartbeat_plan(&planned, fee_lock)?;
    validate_reserve_kept(&planned, fee_lock, fee_coin)?;
    Ok(planned)
}

/// Plans an equivocation report paid from the reserve of the heartbeat fee key.
pub fn plan_evidence(
    rules: &Rules,
    fee_coin: HeartbeatFeeCoin,
    fee_key: &MlDsa65KeygenSeed,
    fee_rate_per_mass: u128,
    evidence: EquivocationEvidence,
) -> Result<Plan, SpendError> {
    let fee_lock = SpendLock::for_mldsa65(fee_key.public_key().as_bytes());
    let operation = NativeOperation::Evidence { evidence };
    let planned = plan_from_fee_reserve(rules, fee_coin, fee_lock, fee_rate_per_mass, operation)?;
    validate_evidence_plan(&planned, fee_lock)?;
    validate_reserve_kept(&planned, fee_lock, fee_coin)?;
    Ok(planned)
}

fn plan_from_fee_reserve(
    rules: &Rules,
    fee_coin: HeartbeatFeeCoin,
    fee_lock: SpendLock,
    fee_rate_per_mass: u128,
    operation: NativeOperation,
) -> Result<Plan, SpendError> {
    let coins = [Coin {
        outpoint: fee_coin.outpoint,
        amount: fee_coin.amount,
        lock: fee_lock,
        path: DerivationPath::DEFAULT,
    }];
    let request = Request {
        coins: &coins,
        payments: Vec::new(),
        reserved: 0,
        released: 0,
        change: fee_lock,
        policy: FeePolicy::PerMass(fee_rate_per_mass.max(rules.minimum_fee_per_mass)),
        payload: Vec::new(),
        operation: Some(operation),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    plan(rules, &request)
}

/// Signs a planned heartbeat without loading the validator's cold wallet.
pub fn sign_heartbeat_with_keys(
    rules: &Rules,
    plan: &Plan,
    fee_key: &MlDsa65KeygenSeed,
    validator_key: &MlDsa65KeygenSeed,
) -> Result<Signed, SpendError> {
    let fee_public_key = fee_key.public_key().to_bytes();
    let fee_lock = SpendLock::for_mldsa65(&fee_public_key);
    validate_heartbeat_plan(plan, fee_lock)?;

    let mut witnesses = fee_key_input_witnesses(plan, fee_key, fee_public_key)?;
    let validator_public_key = validator_key.public_key().to_bytes();
    let message = plan.body.validator_heartbeat_message();
    let signature = sign_key(
        validator_key,
        message.as_bytes(),
        VALIDATOR_HEARTBEAT_CONTEXT,
    )?;
    witnesses.push(Witness::inline(validator_public_key, signature));

    let resolver = single_key_resolver(fee_lock, fee_public_key);
    finish_signed(
        rules,
        plan,
        witnesses,
        &resolver,
        Some(OperationAuthorityTarget::ValidatorConsensus(
            validator_public_key,
        )),
    )
}

/// Signs a planned equivocation report. Evidence needs no operation authority, so the fee key
/// signs alone.
pub fn sign_evidence_with_key(
    rules: &Rules,
    plan: &Plan,
    fee_key: &MlDsa65KeygenSeed,
) -> Result<Signed, SpendError> {
    let fee_public_key = fee_key.public_key().to_bytes();
    let fee_lock = SpendLock::for_mldsa65(&fee_public_key);
    validate_evidence_plan(plan, fee_lock)?;
    let witnesses = fee_key_input_witnesses(plan, fee_key, fee_public_key)?;
    let resolver = single_key_resolver(fee_lock, fee_public_key);
    finish_signed(rules, plan, witnesses, &resolver, None)
}

fn fee_key_input_witnesses(
    plan: &Plan,
    fee_key: &MlDsa65KeygenSeed,
    fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> Result<Vec<Witness>, SpendError> {
    let mut witnesses = Vec::with_capacity(plan.inputs.len() + 1);
    for (index, coin) in plan.inputs.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| SpendError::Verification)?;
        let message = plan.body.spend_message(index, coin.amount, coin.lock)?;
        let signature = sign_key(fee_key, message.as_bytes(), SPEND_CONTEXT)?;
        witnesses.push(Witness::inline(fee_public_key, signature));
    }
    Ok(witnesses)
}

pub const fn bond(
    validator: Hash384,
    owner: SpendLock,
    reward: SpendLock,
    amount: u128,
) -> NativeOperation {
    NativeOperation::Bond {
        validator_id: validator,
        owner_lock: owner,
        reward_lock: reward,
        amount,
    }
}

pub const fn unbond(position: Hash384, nonce: u64) -> NativeOperation {
    NativeOperation::Unbond {
        position_id: position,
        expected_position_nonce: nonce,
    }
}
