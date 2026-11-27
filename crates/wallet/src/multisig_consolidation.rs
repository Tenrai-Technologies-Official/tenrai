use crate::{
    FeePolicy, MultisigError, MultisigPackage, MultisigPlan, MultisigWitnessProfile, Rules,
};
use std::collections::BTreeSet;
use tenrai_primitives::{SpendLock, ThresholdDescriptor, ThresholdPolicy};
use tenrai_wire::{
    IndexedSignature, MLDSA65_SIGNATURE_BYTES, OpaquePayload, OutPoint, TransactionBody,
    TransactionError, TransactionType, TxOutput, WireTransaction, Witness,
};
use thiserror::Error;

/// The largest number of threshold inputs a single offline consolidation package may contain.
pub const MAX_MULTISIG_CONSOLIDATION_INPUTS: usize = 16;

/// A UTXO that the caller has already verified against a finalized ledger anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedMultisigCoin {
    pub outpoint: OutPoint,
    pub amount: u128,
    pub lock: SpendLock,
}

/// Inputs and fee policy for one threshold-output consolidation package.
pub struct MultisigConsolidationRequest<'a> {
    pub descriptor: &'a ThresholdDescriptor,
    pub coins: &'a [FinalizedMultisigCoin],
    pub policy: FeePolicy,
    pub witness_profile: MultisigWitnessProfile,
    pub valid_from: u64,
    /// Caller-selected cap, clamped to the protocol and offline package bounds.
    pub max_inputs: usize,
}

#[derive(Debug, Error)]
pub enum MultisigConsolidationError {
    #[error("at least two finalized threshold outputs are required for consolidation")]
    Insufficient,
    #[error("a consolidation input has a zero amount")]
    ZeroAmount,
    #[error("a consolidation input is not locked to the supplied threshold descriptor")]
    ForeignLock,
    #[error("a consolidation input outpoint appears more than once")]
    DuplicateOutpoint,
    #[error("the requested input cap cannot carry a threshold witness")]
    InputLimit,
    #[error("the selected outputs cannot pay their own consolidation fee")]
    Dust,
    #[error("the requested fee is below the node minimum of {minimum} atoms")]
    FeeTooLow { minimum: u128 },
    #[error("even the smallest eligible consolidation is heavier than the node accepts")]
    TooHeavy,
    #[error("the consolidation fee did not settle")]
    Unsettled,
    #[error("the consolidation arithmetic overflowed")]
    Arithmetic,
    #[error(transparent)]
    Package(#[from] MultisigError),
}

/// Builds a self-paying threshold consolidation package without submitting it.
/// Wait for finality before spending the resulting UTXO.
pub fn build_multisig_consolidation_package(
    rules: &Rules,
    request: &MultisigConsolidationRequest<'_>,
) -> Result<MultisigPlan, MultisigConsolidationError> {
    let lock = SpendLock::for_threshold_mldsa65(request.descriptor);
    validate_coins(request.coins, lock)?;

    let limit = consolidation_input_limit(rules, request.descriptor.policy())
        .min(MAX_MULTISIG_CONSOLIDATION_INPUTS)
        .min(request.max_inputs);
    if limit < 2 {
        return Err(MultisigConsolidationError::InputLimit);
    }
    if request.coins.len() < 2 {
        return Err(MultisigConsolidationError::Insufficient);
    }

    let mut ordered = request.coins.to_vec();
    ordered.sort_by(|left, right| {
        left.amount
            .cmp(&right.amount)
            .then(left.outpoint.cmp(&right.outpoint))
    });

    let maximum = ordered.len().min(limit);
    let mut minimum_fee: Option<u128> = None;
    let mut saw_dust = false;
    let mut saw_size_limit = false;
    for input_count in (2..=maximum).rev() {
        for high_count in 0..=input_count {
            let low_count = input_count - high_count;
            let mut selected = Vec::with_capacity(input_count);
            selected.extend_from_slice(&ordered[..low_count]);
            if high_count != 0 {
                selected.extend_from_slice(&ordered[ordered.len() - high_count..]);
            }
            selected.sort_by_key(|coin| coin.outpoint);
            match build_candidate(rules, request, lock, &selected) {
                Ok(plan) => return Ok(plan),
                Err(CandidateError::Dust) => saw_dust = true,
                Err(CandidateError::FeeTooLow { minimum }) => {
                    minimum_fee = Some(minimum_fee.map_or(minimum, |current| current.min(minimum)));
                }
                Err(CandidateError::SizeLimit) => saw_size_limit = true,
                Err(CandidateError::Fatal(error)) => return Err(error),
            }
        }
    }

    if let Some(minimum) = minimum_fee {
        return Err(MultisigConsolidationError::FeeTooLow { minimum });
    }
    if saw_dust {
        return Err(MultisigConsolidationError::Dust);
    }
    if saw_size_limit {
        return Err(MultisigConsolidationError::TooHeavy);
    }
    Err(MultisigConsolidationError::Insufficient)
}

enum CandidateError {
    Dust,
    FeeTooLow { minimum: u128 },
    SizeLimit,
    Fatal(MultisigConsolidationError),
}

fn validate_coins(
    coins: &[FinalizedMultisigCoin],
    expected_lock: SpendLock,
) -> Result<(), MultisigConsolidationError> {
    let mut outpoints = BTreeSet::new();
    for coin in coins {
        if coin.amount == 0 {
            return Err(MultisigConsolidationError::ZeroAmount);
        }
        if coin.lock != expected_lock {
            return Err(MultisigConsolidationError::ForeignLock);
        }
        if !outpoints.insert(coin.outpoint) {
            return Err(MultisigConsolidationError::DuplicateOutpoint);
        }
    }
    Ok(())
}

fn consolidation_input_limit(rules: &Rules, policy: ThresholdPolicy) -> usize {
    let limits = rules.wire_limits();
    let threshold = u32::from(policy.threshold());
    let checks = limits.max_signature_checks / threshold;
    usize::try_from(limits.max_inputs.min(limits.max_witnesses).min(checks)).unwrap_or(0)
}

fn build_candidate(
    rules: &Rules,
    request: &MultisigConsolidationRequest<'_>,
    lock: SpendLock,
    coins: &[FinalizedMultisigCoin],
) -> Result<MultisigPlan, CandidateError> {
    let available = coins
        .iter()
        .try_fold(0_u128, |total, coin| {
            total
                .checked_add(coin.amount)
                .ok_or(MultisigConsolidationError::Arithmetic)
        })
        .map_err(CandidateError::Fatal)?;
    let mut fee = 0_u128;
    for _ in 0..12 {
        let amount = available.checked_sub(fee).ok_or(CandidateError::Dust)?;
        if amount == 0 {
            return Err(CandidateError::Dust);
        }
        let body = consolidation_body(rules, request.valid_from, coins, lock, amount)
            .map_err(CandidateError::Fatal)?;
        let package = MultisigPackage::new_with_profile(
            request.descriptor.clone(),
            request.witness_profile.clone(),
            body,
            coins.iter().map(|coin| coin.amount).collect(),
        )
        .map_err(|error| CandidateError::Fatal(MultisigConsolidationError::Package(error)))?;
        let mass = match consolidation_mass(&package, rules) {
            Ok(mass) => mass,
            Err(MultisigConsolidationError::TooHeavy) => return Err(CandidateError::SizeLimit),
            Err(error) => return Err(CandidateError::Fatal(error)),
        };
        let minimum = u128::from(mass)
            .checked_mul(rules.minimum_fee_per_mass())
            .ok_or(MultisigConsolidationError::Arithmetic)
            .map_err(CandidateError::Fatal)?;
        let needed = match request.policy {
            FeePolicy::Total(value) if value < minimum => {
                return Err(CandidateError::FeeTooLow { minimum });
            }
            FeePolicy::Total(value) => value,
            FeePolicy::PerMass(rate) => u128::from(mass)
                .checked_mul(rate)
                .ok_or(MultisigConsolidationError::Arithmetic)
                .map_err(CandidateError::Fatal)?
                .max(minimum),
        };
        if needed > available {
            return Err(CandidateError::Dust);
        }
        if needed == fee {
            return Ok(MultisigPlan { package, fee, mass });
        }
        fee = needed;
    }
    Err(CandidateError::Fatal(MultisigConsolidationError::Unsettled))
}

fn consolidation_body(
    rules: &Rules,
    valid_from: u64,
    coins: &[FinalizedMultisigCoin],
    lock: SpendLock,
    amount: u128,
) -> Result<TransactionBody, MultisigConsolidationError> {
    TransactionBody::with_payload(
        rules.protocol_version(),
        rules.chain_id(),
        rules.rules_hash(),
        TransactionType::Payment,
        valid_from,
        rules
            .valid_until(valid_from)
            .map_err(|_| MultisigConsolidationError::Arithmetic)?,
        coins.iter().map(|coin| coin.outpoint).collect(),
        vec![TxOutput { amount, lock }],
        OpaquePayload::empty(),
        None,
        rules.wire_limits(),
    )
    .map_err(|error| match error {
        TransactionError::WireTooLarge
        | TransactionError::TooManyInputs
        | TransactionError::TooManyWitnesses
        | TransactionError::TooManySignatureChecks => MultisigConsolidationError::TooHeavy,
        error => MultisigConsolidationError::Package(MultisigError::Transaction(error)),
    })
}

fn consolidation_mass(
    package: &MultisigPackage,
    rules: &Rules,
) -> Result<u64, MultisigConsolidationError> {
    let signatures = (0..package.input_count())
        .flat_map(|_| {
            (0..package.descriptor().policy().threshold()).map(move |member_index| {
                IndexedSignature::new(member_index, [0; MLDSA65_SIGNATURE_BYTES])
            })
        })
        .collect::<Vec<_>>();
    let threshold = usize::from(package.descriptor().policy().threshold());
    let witnesses = signatures
        .chunks(threshold)
        .map(|signatures| match package.witness_profile() {
            MultisigWitnessProfile::Inline => {
                Witness::threshold_inline(package.descriptor().clone(), signatures.to_vec())
            }
            MultisigWitnessProfile::Referenced { member_locks } => Witness::threshold_referenced(
                package.descriptor().policy(),
                member_locks.clone(),
                signatures.to_vec(),
            ),
        })
        .collect::<Vec<_>>();
    let transaction = WireTransaction::new(package.body().clone(), witnesses, rules.wire_limits())
        .map_err(|error| match error {
            TransactionError::WireTooLarge
            | TransactionError::TooManyInputs
            | TransactionError::TooManyWitnesses
            | TransactionError::TooManySignatureChecks => MultisigConsolidationError::TooHeavy,
            error => MultisigConsolidationError::Package(MultisigError::Transaction(error)),
        })?;
    let mass = rules
        .mass_rules()
        .mass(&transaction)
        .map_err(|_| MultisigConsolidationError::TooHeavy)?;
    if mass > rules.max_transaction_mass() {
        return Err(MultisigConsolidationError::TooHeavy);
    }
    Ok(mass)
}

#[cfg(test)]
mod tests;
