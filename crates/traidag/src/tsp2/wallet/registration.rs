//! A wallet's explicit, fee-capped atomic recipient registration. Creating an owner authorization
//! alone never selects coins or signs a funding transaction.

use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_wire::{
    AnchorInput, NativeOperation, OutPoint, TransactionBody, TransactionType, TxOutput,
    WireTransaction, Witness,
};
use thiserror::Error;

use super::super::recipient_registry_bundle::ensure_recipient_sampler_eligible;
use super::super::registration_funding::tsp2_registration_fee_quote;
use super::super::{Tsp2RecipientRegistryAuthorization, Tsp2RegistrationFrame};
use crate::PaymentRules;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RegistrationFundingCoin {
    pub outpoint: OutPoint,
    pub amount_atoms: u128,
    pub lock: SpendLock,
    pub public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Tsp2RegistrationPlanError {
    #[error("registration funding needs an explicit positive maximum fee")]
    FeeLimitRequired,
    #[error("registration fee {required} atoms exceeds the authorized maximum {maximum}")]
    FeeLimit { required: u128, maximum: u128 },
    #[error("the selected funding coins do not cover the registration fee")]
    Insufficient,
    #[error("registration funding values overflow")]
    ValueOverflow,
    #[error("registration funding repeats an input")]
    DuplicateInput,
    #[error("a funding public key does not match its input lock")]
    InputKey,
    #[error("registration change needs a non-burn lock")]
    ChangeLock,
    #[error("the registration plan is invalid: {0}")]
    Invalid(String),
    #[error("the signed funding differs from the reviewed plan")]
    ChangedFunding,
}

fn invalid(error: impl ToString) -> Tsp2RegistrationPlanError {
    Tsp2RegistrationPlanError::Invalid(error.to_string())
}

/// One reviewed authorization, selected funding inputs, exact effective fee and explicit change.
/// The same plan serves self-registration and a sponsor funding another owner's authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RegistrationFundingPlan {
    authorization: Tsp2RecipientRegistryAuthorization,
    body: TransactionBody,
    coins: Vec<Tsp2RegistrationFundingCoin>,
    fee_atoms: u128,
    change_atoms: u128,
    rules: PaymentRules,
}

impl Tsp2RegistrationFundingPlan {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authorization: Tsp2RecipientRegistryAuthorization,
        params_hash: Hash384,
        rules: PaymentRules,
        mut coins: Vec<Tsp2RegistrationFundingCoin>,
        change_lock: SpendLock,
        valid_from_height: u64,
        valid_until_height: u64,
        maximum_fee_atoms: u128,
    ) -> Result<Self, Tsp2RegistrationPlanError> {
        if maximum_fee_atoms == 0 {
            return Err(Tsp2RegistrationPlanError::FeeLimitRequired);
        }
        if change_lock == SpendLock::BURN {
            return Err(Tsp2RegistrationPlanError::ChangeLock);
        }
        let limits = super::super::registration_frame::tsp2_registration_transaction_limits(
            rules.ledger().transaction_limits(),
        );
        if coins.is_empty() || coins.len() > limits.max_inputs as usize {
            return Err(invalid(
                "registration funding input count is outside its limit",
            ));
        }
        authorization
            .verify_for(rules.chain_id(), params_hash)
            .map_err(invalid)?;
        ensure_recipient_sampler_eligible(authorization.record()).map_err(invalid)?;
        coins.sort_unstable_by_key(|coin| coin.outpoint);
        if coins
            .windows(2)
            .any(|pair| pair[0].outpoint == pair[1].outpoint)
        {
            return Err(Tsp2RegistrationPlanError::DuplicateInput);
        }
        for coin in &coins {
            if coin.amount_atoms == 0 || SpendLock::for_mldsa65(&coin.public_key) != coin.lock {
                return Err(Tsp2RegistrationPlanError::InputKey);
            }
        }
        let total = coins
            .iter()
            .try_fold(0_u128, |sum, coin| sum.checked_add(coin.amount_atoms))
            .ok_or(Tsp2RegistrationPlanError::ValueOverflow)?;
        let build = |change: Option<u128>| {
            TransactionBody::new(
                rules.protocol_version(),
                rules.chain_id(),
                rules.ledger().hash(),
                TransactionType::PrivateRegister,
                valid_from_height,
                valid_until_height,
                coins.iter().map(|coin| coin.outpoint).collect(),
                change
                    .into_iter()
                    .map(|amount| TxOutput {
                        amount,
                        lock: change_lock,
                    })
                    .collect(),
                Some(NativeOperation::PrivateRegister {
                    authorization_id: authorization.id(),
                }),
                limits,
            )
            .map_err(invalid)
        };
        let quote = |body| {
            let placeholders = coins
                .iter()
                .map(|coin| {
                    Witness::inline(coin.public_key, [0; tenrai_wire::MLDSA65_SIGNATURE_BYTES])
                })
                .collect();
            let transaction = WireTransaction::new(body, placeholders, limits).map_err(invalid)?;
            tsp2_registration_fee_quote(&transaction, rules).map_err(invalid)
        };
        let with_change = quote(build(Some(1))?)?.minimum_fee_atoms;
        let (body, fee_atoms, change_atoms) = match total.checked_sub(with_change) {
            Some(change) if change > 0 => (build(Some(change))?, with_change, change),
            _ => {
                let body = build(None)?;
                let without_change = quote(body.clone())?.minimum_fee_atoms;
                if total < without_change {
                    return Err(Tsp2RegistrationPlanError::Insufficient);
                }
                (body, total, 0)
            }
        };
        if fee_atoms > maximum_fee_atoms {
            return Err(Tsp2RegistrationPlanError::FeeLimit {
                required: fee_atoms,
                maximum: maximum_fee_atoms,
            });
        }
        Ok(Self {
            authorization,
            body,
            coins,
            fee_atoms,
            change_atoms,
            rules,
        })
    }

    pub const fn body(&self) -> &TransactionBody {
        &self.body
    }
    pub fn coins(&self) -> &[Tsp2RegistrationFundingCoin] {
        &self.coins
    }
    pub const fn fee_atoms(&self) -> u128 {
        self.fee_atoms
    }
    pub const fn change_atoms(&self) -> u128 {
        self.change_atoms
    }
    pub const fn owner(&self) -> SpendLock {
        self.authorization.owner()
    }

    /// Verifies the actual sponsor signatures against every reviewed input before assembly.
    pub fn finish(
        &self,
        funding: WireTransaction,
    ) -> Result<Tsp2RegistrationFrame, Tsp2RegistrationPlanError> {
        if funding.body() != &self.body {
            return Err(Tsp2RegistrationPlanError::ChangedFunding);
        }
        let anchors: Vec<_> = self
            .coins
            .iter()
            .map(|coin| AnchorInput {
                amount: coin.amount_atoms,
                lock: coin.lock,
            })
            .collect();
        tenrai_wire::verify_input_authorizations(&funding, &anchors).map_err(invalid)?;
        Tsp2RegistrationFrame::new(
            self.authorization.clone(),
            funding,
            self.rules.ledger().transaction_limits(),
        )
        .map_err(invalid)
    }
}

#[cfg(test)]
#[path = "registration_tests.rs"]
mod tests;
