//! Explicit spending of finalized conditional outputs. Ordinary coin selection
//! never selects these outputs and no preimage substitutes for an owner key.

use crate::{
    DerivationPath, FeePolicy, Rules, Signed, SigningPurpose, SpendError, Wallet, WalletError,
};
use std::collections::BTreeSet;
use tenrai_primitives::{
    NATIVE_LOCK_MIN_PROTOCOL_VERSION, NativeBranch, NativeLock, NativeLockError, SpendLock,
};
use tenrai_wire::{
    AnchorInput, MLDSA65_SIGNATURE_BYTES, OpaquePayload, OutPoint, TransactionBody,
    TransactionError, TransactionType, TxOutput, WireTransaction, Witness,
    verify_input_authorizations,
};
use thiserror::Error;

/// A conditional UTXO already verified against the selected finalized snapshot.
#[derive(Clone, Debug)]
pub struct NativeCoin {
    pub outpoint: OutPoint,
    pub amount: u128,
    pub lock: SpendLock,
    pub created_height: u64,
    pub descriptor: NativeLock,
    pub branch: NativeBranch,
    pub preimage: Vec<u8>,
    pub path: DerivationPath,
}

pub struct NativeSweepRequest<'a> {
    pub coins: &'a [NativeCoin],
    pub destination: SpendLock,
    pub policy: FeePolicy,
    pub valid_from: u64,
    pub valid_until: u64,
    pub payload: Vec<u8>,
}

/// Immutable reviewed plan; a signer also rechecks its rules and exact fee/mass.
pub struct NativePlan {
    body: TransactionBody,
    inputs: Vec<NativeCoin>,
    fee: u128,
    mass: u64,
}

impl NativePlan {
    pub fn body(&self) -> &TransactionBody {
        &self.body
    }
    pub fn inputs(&self) -> &[NativeCoin] {
        &self.inputs
    }
    pub const fn fee(&self) -> u128 {
        self.fee
    }
    pub const fn mass(&self) -> u64 {
        self.mass
    }
}

#[derive(Debug, Error)]
pub enum NativeSpendError {
    #[error("native locks are not activated by the selected protocol")]
    NotActivated,
    #[error("choose at least one finalized native output")]
    NoInputs,
    #[error("a native output appears more than once")]
    DuplicateOutpoint,
    #[error("a native output has a zero amount")]
    ZeroAmount,
    #[error("the supplied native descriptor does not match the anchored output lock")]
    ForeignLock,
    #[error("the input is newer than the finalized snapshot")]
    Unfinalized,
    #[error("the transaction must start after the selected finalized snapshot")]
    StaleValidity,
    #[error("the selected native outputs cannot pay their fee")]
    Dust,
    #[error("the requested fee is below the node minimum of {minimum} atoms")]
    FeeTooLow { minimum: u128 },
    #[error("the native transaction exceeds the network mass limit")]
    TooHeavy,
    #[error("native transaction arithmetic overflowed")]
    Arithmetic,
    #[error("the native transaction failed its own authorization checks")]
    Verification,
    #[error("the native transaction plan belongs to different rules")]
    RulesMismatch,
    #[error(transparent)]
    Condition(#[from] NativeLockError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error(transparent)]
    Spend(#[from] SpendError),
}

/// Sweeps exactly the supplied finalized outputs to one reviewed destination.
/// Fee quoting includes the complete native descriptor, secret, key and signature.
pub fn build_native_sweep(
    rules: &Rules,
    request: &NativeSweepRequest<'_>,
) -> Result<NativePlan, NativeSpendError> {
    validate_coins(
        rules,
        request.coins,
        request.valid_from,
        request.valid_until,
    )?;
    if request.payload.len() > rules.max_payload_bytes() {
        return Err(SpendError::Payload(rules.max_payload_bytes()).into());
    }
    let mut inputs = request.coins.to_vec();
    inputs.sort_by_key(|coin| coin.outpoint);
    let total = input_total(&inputs)?;
    let make_body = |amount| {
        TransactionBody::with_payload(
            rules.protocol_version(),
            rules.chain_id(),
            rules.rules_hash(),
            TransactionType::Payment,
            request.valid_from,
            request.valid_until,
            inputs.iter().map(|coin| coin.outpoint).collect(),
            vec![TxOutput {
                amount,
                lock: request.destination,
            }],
            OpaquePayload::new(request.payload.clone())?,
            None,
            rules.wire_limits(),
        )
    };
    // Fixed-width output amounts make the zero-signature quote byte-exact for
    // the final fee-adjusted body, without a fee iteration or discarded signing.
    let quote = dummy_transaction(rules, make_body(total)?, &inputs)?;
    let mass = transaction_mass(rules, &quote)?;
    let minimum = u128::from(mass)
        .checked_mul(rules.minimum_fee_per_mass())
        .ok_or(NativeSpendError::Arithmetic)?;
    let fee = match request.policy {
        FeePolicy::Total(fee) if fee < minimum => {
            return Err(NativeSpendError::FeeTooLow { minimum });
        }
        FeePolicy::Total(fee) => fee,
        FeePolicy::PerMass(rate) => u128::from(mass)
            .checked_mul(rate)
            .ok_or(NativeSpendError::Arithmetic)?
            .max(minimum),
    };
    let amount = total
        .checked_sub(fee)
        .filter(|amount| *amount > 0)
        .ok_or(NativeSpendError::Dust)?;
    let body = make_body(amount)?;
    Ok(NativePlan {
        body,
        inputs,
        fee,
        mass,
    })
}

pub fn sign_native_sweep(
    rules: &Rules,
    plan: &NativePlan,
    wallet: &Wallet,
) -> Result<Signed, NativeSpendError> {
    if plan.body.protocol_version() != rules.protocol_version()
        || plan.body.chain_id() != rules.chain_id()
        || plan.body.rules_hash() != rules.rules_hash()
    {
        return Err(NativeSpendError::RulesMismatch);
    }
    validate_coins(
        rules,
        &plan.inputs,
        plan.body.valid_from_height(),
        plan.body.valid_until_height(),
    )?;
    let mut witnesses = Vec::with_capacity(plan.inputs.len());
    let mut anchors = Vec::with_capacity(plan.inputs.len());
    for (index, coin) in plan.inputs.iter().enumerate() {
        let owner = coin.descriptor.authorization_lock(
            coin.branch,
            &coin.preimage,
            plan.body.valid_from_height(),
            plan.body.valid_until_height(),
        )?;
        if wallet.lock_at(coin.path)? != owner {
            return Err(NativeSpendError::Verification);
        }
        let message = plan.body.spend_message(
            u32::try_from(index).map_err(|_| NativeSpendError::Arithmetic)?,
            coin.amount,
            coin.lock,
        )?;
        let (public_key, signature) =
            wallet.sign_at(coin.path, message.as_bytes(), SigningPurpose::Spend)?;
        witnesses.push(Witness::native(
            coin.descriptor,
            coin.branch,
            coin.preimage.clone(),
            public_key.to_bytes(),
            signature,
        )?);
        anchors.push(AnchorInput {
            amount: coin.amount,
            lock: coin.lock,
        });
    }
    let transaction = WireTransaction::new(plan.body.clone(), witnesses, rules.wire_limits())?;
    let mass = transaction_mass(rules, &transaction)?;
    if mass != plan.mass {
        return Err(NativeSpendError::Verification);
    }
    verify_input_authorizations(&transaction, &anchors)
        .map_err(|_| NativeSpendError::Verification)?;
    let bytes = transaction.canonical_bytes();
    let id = transaction.transaction_id();
    Ok(Signed {
        transaction,
        bytes,
        id,
        mass,
    })
}

fn validate_coins(
    rules: &Rules,
    coins: &[NativeCoin],
    valid_from: u64,
    valid_until: u64,
) -> Result<(), NativeSpendError> {
    if rules.protocol_version() < NATIVE_LOCK_MIN_PROTOCOL_VERSION {
        return Err(NativeSpendError::NotActivated);
    }
    if coins.is_empty() {
        return Err(NativeSpendError::NoInputs);
    }
    let next = rules
        .finalized_height
        .checked_add(1)
        .ok_or(NativeSpendError::Arithmetic)?;
    if valid_from < next {
        return Err(NativeSpendError::StaleValidity);
    }
    if valid_until > rules.valid_until(valid_from)? {
        return Err(SpendError::Transaction(TransactionError::ValidityWindowTooLong).into());
    }
    let mut seen = BTreeSet::new();
    for coin in coins {
        if coin.amount == 0 {
            return Err(NativeSpendError::ZeroAmount);
        }
        if !seen.insert(coin.outpoint) {
            return Err(NativeSpendError::DuplicateOutpoint);
        }
        if coin.created_height > rules.finalized_height {
            return Err(NativeSpendError::Unfinalized);
        }
        coin.descriptor.validate()?;
        if coin.descriptor.lock() != coin.lock {
            return Err(NativeSpendError::ForeignLock);
        }
        coin.descriptor
            .authorization_lock(coin.branch, &coin.preimage, valid_from, valid_until)?;
    }
    Ok(())
}

fn input_total(inputs: &[NativeCoin]) -> Result<u128, NativeSpendError> {
    inputs.iter().try_fold(0u128, |total, coin| {
        total
            .checked_add(coin.amount)
            .ok_or(NativeSpendError::Arithmetic)
    })
}

fn dummy_transaction(
    rules: &Rules,
    body: TransactionBody,
    inputs: &[NativeCoin],
) -> Result<WireTransaction, NativeSpendError> {
    let witnesses = inputs
        .iter()
        .map(|coin| {
            Witness::native(
                coin.descriptor,
                coin.branch,
                coin.preimage.clone(),
                [0; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
                [0; MLDSA65_SIGNATURE_BYTES],
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WireTransaction::new(body, witnesses, rules.wire_limits())?)
}

fn transaction_mass(rules: &Rules, transaction: &WireTransaction) -> Result<u64, NativeSpendError> {
    let mass = rules
        .mass_rules()
        .mass(transaction)
        .map_err(|_| NativeSpendError::Arithmetic)?;
    if mass > rules.max_transaction_mass() {
        return Err(NativeSpendError::TooHeavy);
    }
    Ok(mass)
}

#[cfg(test)]
mod tests;
