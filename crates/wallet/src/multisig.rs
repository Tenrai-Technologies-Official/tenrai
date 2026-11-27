use crate::{DerivationPath, FeePolicy, Rules, Signed, Wallet, WalletError};
use tenrai_multisig::{
    MultisigError as PackageError, MultisigPackage as CoreMultisigPackage,
    decode_multisig_descriptor as decode_multisig_descriptor_core,
    encode_multisig_descriptor as encode_multisig_descriptor_core,
};
use tenrai_primitives::{
    Hash384, SpendLock, ThresholdDescriptor, ThresholdPolicy,
    params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES,
};
use tenrai_wire::{
    IndexedSignature, MLDSA65_SIGNATURE_BYTES, Mldsa65KeyResolver, OpaquePayload, OutPoint,
    TransactionBody, TransactionError, TransactionType, TxOutput, WireTransaction, Witness,
};
use thiserror::Error;

pub use tenrai_multisig::{
    MAX_MULTISIG_DESCRIPTOR_BYTES, MAX_MULTISIG_PACKAGE_BYTES, MultisigWitnessProfile,
};

const MAX_FEE_ROUNDS: usize = 12;

#[derive(Debug, Error)]
pub enum MultisigError {
    #[error("the threshold descriptor is malformed")]
    Descriptor,
    #[error("the multisig package is malformed")]
    Package,
    #[error("the package only supports transparent payment transactions")]
    UnsupportedTransaction,
    #[error("a multisig payment needs at least one recipient")]
    NoRecipients,
    #[error("the package contains an invalid multisig input")]
    InvalidInput,
    #[error("the selected outputs cannot cover the payment and fee")]
    Insufficient,
    #[error("the payment needs more inputs than one transaction may carry; merge outputs first")]
    InputLimit,
    #[error("the package fee did not settle")]
    Unsettled,
    #[error("the package is heavier than the node accepts")]
    TooHeavy,
    #[error("the package fee is below the node minimum of {minimum} atoms")]
    FeeTooLow { minimum: u128 },
    #[error("the signing key is not a member of this descriptor")]
    NotMember,
    #[error("this member has already signed input {input}")]
    DuplicateSignature { input: u32 },
    #[error("a partial signature is invalid")]
    InvalidSignature,
    #[error("referenced multisig witnesses require an explicit local key resolver")]
    ReferencedResolverRequired,
    #[error("the packages do not describe the same transaction")]
    DifferentPackage,
    #[error("the package is incomplete: {missing} signature(s) are still required")]
    Incomplete { missing: usize },
    #[error("the package values are not balanced")]
    ValueBalance,
    #[error("the package arithmetic overflowed")]
    Arithmetic,
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
}

/// One finalized output controlled by the descriptor used for a package.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultisigCoin {
    pub outpoint: OutPoint,
    pub amount: u128,
}

/// Inputs and outputs for one transparent threshold payment.
pub struct MultisigPaymentRequest<'a> {
    pub descriptor: &'a ThresholdDescriptor,
    pub coins: &'a [MultisigCoin],
    pub payments: Vec<TxOutput>,
    pub change: SpendLock,
    pub policy: FeePolicy,
    pub payload: Vec<u8>,
    pub valid_from: u64,
}

/// Wallet wrapper around the canonical offline package codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultisigPackage(CoreMultisigPackage);

/// The fee and fixed mass of a newly prepared package.
pub struct MultisigPlan {
    pub package: MultisigPackage,
    pub fee: u128,
    pub mass: u64,
}

impl MultisigPackage {
    pub fn new(
        descriptor: ThresholdDescriptor,
        body: TransactionBody,
        input_amounts: Vec<u128>,
    ) -> Result<Self, MultisigError> {
        CoreMultisigPackage::new(descriptor, body, input_amounts)
            .map(Self)
            .map_err(map_package_error)
    }

    pub fn new_with_profile(
        descriptor: ThresholdDescriptor,
        witness_profile: MultisigWitnessProfile,
        body: TransactionBody,
        input_amounts: Vec<u128>,
    ) -> Result<Self, MultisigError> {
        CoreMultisigPackage::new_with_profile(descriptor, witness_profile, body, input_amounts)
            .map(Self)
            .map_err(map_package_error)
    }

    pub fn descriptor(&self) -> &ThresholdDescriptor {
        self.0.descriptor()
    }

    pub fn witness_profile(&self) -> &MultisigWitnessProfile {
        self.0.witness_profile()
    }

    pub const fn body(&self) -> &TransactionBody {
        self.0.body()
    }

    pub fn input_amounts(&self) -> &[u128] {
        self.0.input_amounts()
    }

    pub fn input_count(&self) -> usize {
        self.0.input_count()
    }

    pub fn signature_count(&self) -> usize {
        self.0.signature_count()
    }

    pub fn required_signature_count(&self) -> usize {
        self.0.required_signature_count()
    }

    pub fn missing_signature_count(&self) -> usize {
        self.0.missing_signature_count()
    }

    pub fn is_complete(&self) -> bool {
        self.0.is_complete()
    }

    pub fn fee(&self) -> Result<u128, MultisigError> {
        self.0.fee().map_err(map_package_error)
    }

    pub fn template_digest(&self) -> Hash384 {
        self.0.template_digest()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, MultisigError> {
        self.0.canonical_bytes().map_err(map_package_error)
    }

    pub fn from_bytes(bytes: &[u8], rules: &Rules) -> Result<Self, MultisigError> {
        CoreMultisigPackage::from_bytes(bytes, rules.wire_limits())
            .map(Self)
            .map_err(map_package_error)
    }

    /// Decodes a bounded package for a disconnected signer.
    pub fn from_bytes_offline(bytes: &[u8]) -> Result<Self, MultisigError> {
        CoreMultisigPackage::from_bytes_offline(bytes)
            .map(Self)
            .map_err(map_package_error)
    }

    pub fn sign_member(self, wallet: &Wallet, path: DerivationPath) -> Result<Self, MultisigError> {
        let public_key = wallet.public_key_at(path)?.to_bytes();
        let messages = self
            .0
            .member_signing_messages(public_key)
            .map_err(map_package_error)?;
        let mut signatures = Vec::with_capacity(messages.len());
        for message in messages {
            let (_, signature) =
                wallet.sign_at(path, message.as_bytes(), crate::SigningPurpose::Spend)?;
            signatures.push(signature);
        }
        self.0
            .add_member_signatures(public_key, signatures)
            .map(Self)
            .map_err(map_package_error)
    }

    pub fn combine(packages: Vec<Self>) -> Result<Self, MultisigError> {
        CoreMultisigPackage::combine(packages.into_iter().map(|package| package.0).collect())
            .map(Self)
            .map_err(map_package_error)
    }

    pub fn complete(&self, rules: &Rules) -> Result<Signed, MultisigError> {
        let transaction = self
            .0
            .complete(rules.wire_limits())
            .map_err(map_package_error)?;
        finish_completed_package(self, rules, transaction)
    }

    pub fn complete_with_resolver(
        &self,
        rules: &Rules,
        resolver: &dyn Mldsa65KeyResolver,
    ) -> Result<Signed, MultisigError> {
        let transaction = self
            .0
            .complete_with_resolver(rules.wire_limits(), resolver)
            .map_err(map_package_error)?;
        finish_completed_package(self, rules, transaction)
    }

    pub fn complete_with_descriptor_resolver(
        &self,
        rules: &Rules,
    ) -> Result<Signed, MultisigError> {
        let transaction = self
            .0
            .complete_with_descriptor_resolver(rules.wire_limits())
            .map_err(map_package_error)?;
        finish_completed_package(self, rules, transaction)
    }
}

fn finish_completed_package(
    package: &MultisigPackage,
    rules: &Rules,
    transaction: WireTransaction,
) -> Result<Signed, MultisigError> {
    let mass = rules
        .mass_rules()
        .mass(&transaction)
        .map_err(|_| MultisigError::TooHeavy)?;
    if mass > rules.max_transaction_mass() {
        return Err(MultisigError::TooHeavy);
    }
    let minimum = u128::from(mass)
        .checked_mul(rules.minimum_fee_per_mass())
        .ok_or(MultisigError::Arithmetic)?;
    if package.fee()? < minimum {
        return Err(MultisigError::FeeTooLow { minimum });
    }
    Ok(Signed {
        bytes: transaction.canonical_bytes(),
        id: transaction.transaction_id(),
        transaction,
        mass,
    })
}

pub fn build_payment_package(
    rules: &Rules,
    request: &MultisigPaymentRequest<'_>,
) -> Result<MultisigPlan, MultisigError> {
    build_payment_package_with_profile(rules, request, MultisigWitnessProfile::Inline)
}

pub fn build_payment_package_with_profile(
    rules: &Rules,
    request: &MultisigPaymentRequest<'_>,
    witness_profile: MultisigWitnessProfile,
) -> Result<MultisigPlan, MultisigError> {
    if request.payments.is_empty() {
        return Err(MultisigError::NoRecipients);
    }
    if request.payload.len() > rules.max_payload_bytes().min(MAX_TRANSPARENT_PAYLOAD_BYTES) {
        return Err(MultisigError::Package);
    }
    let output_limit = usize::try_from(rules.wire_limits().max_outputs).unwrap_or(0);
    if request.payments.len() >= output_limit {
        return Err(MultisigError::Package);
    }
    let paid = request
        .payments
        .iter()
        .try_fold(0_u128, |total, output| checked_add(total, output.amount))?;
    let mut input_limit = multisig_input_limit(rules, request.descriptor.policy());
    if input_limit == 0 {
        return Err(MultisigError::InputLimit);
    }
    'limits: loop {
        let mut fee = 0_u128;
        for _ in 0..MAX_FEE_ROUNDS {
            let required = checked_add(paid, fee)?;
            let mut inputs = select_coins(request.coins, required.max(1), input_limit)?;
            inputs.sort_by_key(|coin| coin.outpoint);
            let available = inputs
                .iter()
                .try_fold(0_u128, |total, coin| checked_add(total, coin.amount))?;
            let change = available
                .checked_sub(required)
                .ok_or(MultisigError::Arithmetic)?;
            let mut outputs = request.payments.clone();
            if change > 0 {
                outputs.push(TxOutput {
                    amount: change,
                    lock: request.change,
                });
            }
            let body = payment_body(rules, request, &inputs, outputs)?;
            let package = MultisigPackage::new_with_profile(
                request.descriptor.clone(),
                witness_profile.clone(),
                body,
                inputs.iter().map(|coin| coin.amount).collect(),
            )?;
            let mass = match package_mass(&package, rules) {
                // Every input carries the descriptor and its signatures, so bytes run out before the input limit.
                Err(MultisigError::Transaction(TransactionError::WireTooLarge))
                    if inputs.len() > 1 =>
                {
                    input_limit = inputs.len() - 1;
                    continue 'limits;
                }
                mass => mass?,
            };
            let minimum = u128::from(mass)
                .checked_mul(rules.minimum_fee_per_mass())
                .ok_or(MultisigError::Arithmetic)?;
            let needed = match request.policy {
                FeePolicy::Total(value) if value < minimum => {
                    return Err(MultisigError::FeeTooLow { minimum });
                }
                FeePolicy::Total(value) => value,
                FeePolicy::PerMass(rate) => u128::from(mass)
                    .checked_mul(rate)
                    .ok_or(MultisigError::Arithmetic)?
                    .max(minimum),
            };
            if needed <= fee {
                return Ok(MultisigPlan { package, fee, mass });
            }
            fee = needed;
        }
        return Err(MultisigError::Unsettled);
    }
}

pub fn encode_multisig_descriptor(
    descriptor: &ThresholdDescriptor,
) -> Result<Vec<u8>, MultisigError> {
    encode_multisig_descriptor_core(descriptor).map_err(map_package_error)
}

pub fn decode_multisig_descriptor(bytes: &[u8]) -> Result<ThresholdDescriptor, MultisigError> {
    decode_multisig_descriptor_core(bytes).map_err(map_package_error)
}

fn map_package_error(error: PackageError) -> MultisigError {
    match error {
        PackageError::Descriptor => MultisigError::Descriptor,
        PackageError::Package => MultisigError::Package,
        PackageError::UnsupportedTransaction => MultisigError::UnsupportedTransaction,
        PackageError::InvalidInput => MultisigError::InvalidInput,
        PackageError::NotMember => MultisigError::NotMember,
        PackageError::DuplicateSignature { input } => MultisigError::DuplicateSignature { input },
        PackageError::InvalidSignature => MultisigError::InvalidSignature,
        PackageError::ReferencedResolverRequired => MultisigError::ReferencedResolverRequired,
        PackageError::DifferentPackage => MultisigError::DifferentPackage,
        PackageError::Incomplete { missing } => MultisigError::Incomplete { missing },
        PackageError::ValueBalance => MultisigError::ValueBalance,
        PackageError::Arithmetic => MultisigError::Arithmetic,
        PackageError::Transaction(error) => MultisigError::Transaction(error),
    }
}

fn checked_add(left: u128, right: u128) -> Result<u128, MultisigError> {
    left.checked_add(right).ok_or(MultisigError::Arithmetic)
}

fn multisig_input_limit(rules: &Rules, policy: ThresholdPolicy) -> usize {
    let limits = rules.wire_limits();
    let threshold = u32::from(policy.threshold());
    let checks = limits.max_signature_checks / threshold;
    usize::try_from(limits.max_inputs.min(limits.max_witnesses).min(checks)).unwrap_or(0)
}

fn select_coins(
    coins: &[MultisigCoin],
    target: u128,
    limit: usize,
) -> Result<Vec<MultisigCoin>, MultisigError> {
    let mut ordered = coins.to_vec();
    ordered.sort_by(|left, right| {
        left.amount
            .cmp(&right.amount)
            .then(left.outpoint.cmp(&right.outpoint))
    });
    if let Some(coin) = ordered.iter().find(|coin| coin.amount >= target) {
        return Ok(vec![*coin]);
    }
    let mut selected = Vec::new();
    let mut total = 0_u128;
    for coin in ordered.into_iter().rev().take(limit) {
        total = checked_add(total, coin.amount)?;
        selected.push(coin);
        if total >= target {
            return Ok(selected);
        }
    }
    let available = coins
        .iter()
        .try_fold(0_u128, |total, coin| checked_add(total, coin.amount))?;
    if available >= target {
        Err(MultisigError::InputLimit)
    } else {
        Err(MultisigError::Insufficient)
    }
}

fn payment_body(
    rules: &Rules,
    request: &MultisigPaymentRequest<'_>,
    inputs: &[MultisigCoin],
    outputs: Vec<TxOutput>,
) -> Result<TransactionBody, MultisigError> {
    let points = inputs.iter().map(|coin| coin.outpoint).collect();
    let payload = if request.payload.is_empty() {
        OpaquePayload::empty()
    } else {
        OpaquePayload::new(request.payload.clone()).map_err(|_| MultisigError::Package)?
    };
    let valid_until = rules
        .valid_until(request.valid_from)
        .map_err(|_| MultisigError::Arithmetic)?;
    TransactionBody::with_payload(
        rules.protocol_version(),
        rules.chain_id(),
        rules.rules_hash(),
        TransactionType::Payment,
        request.valid_from,
        valid_until,
        points,
        outputs,
        payload,
        None,
        rules.wire_limits(),
    )
    .map_err(Into::into)
}

fn package_mass(package: &MultisigPackage, rules: &Rules) -> Result<u64, MultisigError> {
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
    let transaction = WireTransaction::new(package.body().clone(), witnesses, rules.wire_limits())?;
    let mass = rules
        .mass_rules()
        .mass(&transaction)
        .map_err(|_| MultisigError::TooHeavy)?;
    if mass > rules.max_transaction_mass() {
        return Err(MultisigError::TooHeavy);
    }
    Ok(mass)
}

#[cfg(test)]
#[path = "multisig/size_tests.rs"]
mod size_tests;
#[cfg(test)]
#[path = "multisig/tests.rs"]
mod tests;
