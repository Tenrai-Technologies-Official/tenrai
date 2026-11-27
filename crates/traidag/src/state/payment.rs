use super::{PaymentAnchor, key_registry_authorization::verify_anchored_input_authorizations};
use crate::{
    AnchorInput, AuthorizationError, ExecutionRules, KeyRegistry, KeyRegistryError,
    KeyRegistryNodeReader, KeyRegistryRecord, LedgerRules, TransactionEra, TransactionError,
    TransactionMassError, TransactionType, UtxoMap, UtxoMapError, UtxoNodeReader, WireTransaction,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Rules that bind a registered payment to one network profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaymentRules {
    chain_id: Hash384,
    protocol_version: u16,
    ledger: LedgerRules,
    earlier: &'static [TransactionEra],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PaymentRulesError {
    #[error("payment rules require a nonzero chain ID")]
    ZeroChainId,
    #[error("payment rules require a nonzero protocol version")]
    ZeroProtocolVersion,
}

impl PaymentRules {
    pub const fn from_execution_rules(rules: ExecutionRules) -> Self {
        Self {
            chain_id: rules.chain_id(),
            protocol_version: rules.protocol_version(),
            ledger: rules.ledger(),
            earlier: rules.earlier_transactions(),
        }
    }

    pub fn new(
        chain_id: Hash384,
        protocol_version: u16,
        ledger: LedgerRules,
    ) -> Result<Self, PaymentRulesError> {
        if chain_id == Hash384::ZERO {
            return Err(PaymentRulesError::ZeroChainId);
        }
        if protocol_version == 0 {
            return Err(PaymentRulesError::ZeroProtocolVersion);
        }
        Ok(Self {
            chain_id,
            protocol_version,
            ledger,
            earlier: &[],
        })
    }

    #[cfg(test)]
    pub(crate) const fn after(self, earlier: &'static [TransactionEra]) -> Self {
        Self { earlier, ..self }
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn ledger(self) -> LedgerRules {
        self.ledger
    }

    /// The ledger rules a transaction of `protocol_version` has to name: those of these rules,
    /// or those it was signed for under an earlier version these rules still take.
    pub fn signed_ledger_hash(self, protocol_version: u16) -> Option<Hash384> {
        if protocol_version == self.protocol_version {
            return Some(self.ledger.hash());
        }
        self.earlier
            .iter()
            .find(|era| era.protocol_version() == protocol_version)
            .map(|era| era.ledger_hash())
    }

    /// Work keeps the rules it registered under, so a cut also runs what registered under an
    /// earlier rule set of its chain.
    pub(crate) fn runs(self, registered: Self) -> bool {
        registered == self
            || (registered.chain_id == self.chain_id
                && registered.protocol_version < self.protocol_version
                && self.signed_ledger_hash(registered.protocol_version)
                    == Some(registered.ledger.hash()))
    }
}

/// A transparent transaction authenticated against one verified work-anchor UTXO state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentRegistration {
    transaction: WireTransaction,
    anchor_inputs: Vec<AnchorInput>,
    key_records: Vec<KeyRegistryRecord>,
    anchor: PaymentAnchor,
    rules: PaymentRules,
    fee: PaymentFee,
}

impl PaymentRegistration {
    pub fn transaction(&self) -> &WireTransaction {
        &self.transaction
    }

    pub const fn anchor(&self) -> PaymentAnchor {
        self.anchor
    }

    pub const fn fee(&self) -> PaymentFee {
        self.fee
    }

    pub(crate) const fn rules(&self) -> PaymentRules {
        self.rules
    }

    pub(crate) fn anchor_inputs(&self) -> &[AnchorInput] {
        &self.anchor_inputs
    }

    pub(crate) fn key_records(&self) -> &[KeyRegistryRecord] {
        &self.key_records
    }
}

/// Anchored state used to admit a transparent transaction.
pub(crate) struct AnchoredPaymentState<'a, U, K> {
    utxos: &'a UtxoMap,
    utxo_reader: &'a U,
    key_registry: &'a KeyRegistry,
    key_registry_reader: &'a K,
}

impl<'a, U, K> AnchoredPaymentState<'a, U, K> {
    pub(crate) const fn new(
        utxos: &'a UtxoMap,
        utxo_reader: &'a U,
        key_registry: &'a KeyRegistry,
        key_registry_reader: &'a K,
    ) -> Self {
        Self {
            utxos,
            utxo_reader,
            key_registry,
            key_registry_reader,
        }
    }
}

/// Value moved between transparent inputs and native state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AnchoredValueAdjustment {
    reserved_atoms: u128,
    released_atoms: u128,
}

impl AnchoredValueAdjustment {
    pub(crate) const fn none() -> Self {
        Self::new(0, 0)
    }

    pub(crate) const fn new(reserved_atoms: u128, released_atoms: u128) -> Self {
        Self {
            reserved_atoms,
            released_atoms,
        }
    }
}

/// All inputs required to register a transaction against a resolved anchor.
pub(crate) struct AnchoredTransactionRequest<'a, U, K> {
    transaction: WireTransaction,
    rules: PaymentRules,
    payment_anchor: PaymentAnchor,
    state: AnchoredPaymentState<'a, U, K>,
    value_adjustment: AnchoredValueAdjustment,
}

impl<'a, U, K> AnchoredTransactionRequest<'a, U, K> {
    pub(crate) fn new(
        transaction: WireTransaction,
        rules: PaymentRules,
        payment_anchor: PaymentAnchor,
        state: AnchoredPaymentState<'a, U, K>,
    ) -> Self {
        Self {
            transaction,
            rules,
            payment_anchor,
            state,
            value_adjustment: AnchoredValueAdjustment::none(),
        }
    }

    pub(crate) const fn with_value_adjustment(
        mut self,
        value_adjustment: AnchoredValueAdjustment,
    ) -> Self {
        self.value_adjustment = value_adjustment;
        self
    }
}

/// The exact integer fee charged by an effective payment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaymentFee {
    total_atoms: u128,
    minimum_atoms: u128,
    priority_atoms: u128,
    mass: u64,
}

impl PaymentFee {
    pub(crate) const fn zero() -> Self {
        Self {
            total_atoms: 0,
            minimum_atoms: 0,
            priority_atoms: 0,
            mass: 0,
        }
    }

    pub(crate) fn checked_add(self, other: Self) -> Result<Self, PaymentError> {
        Ok(Self {
            total_atoms: self
                .total_atoms
                .checked_add(other.total_atoms)
                .ok_or(PaymentError::AggregateOverflow)?,
            minimum_atoms: self
                .minimum_atoms
                .checked_add(other.minimum_atoms)
                .ok_or(PaymentError::AggregateOverflow)?,
            priority_atoms: self
                .priority_atoms
                .checked_add(other.priority_atoms)
                .ok_or(PaymentError::AggregateOverflow)?,
            mass: self
                .mass
                .checked_add(other.mass)
                .ok_or(PaymentError::AggregateOverflow)?,
        })
    }

    #[cfg(test)]
    pub(crate) const fn for_test(total_atoms: u128) -> Self {
        Self {
            total_atoms,
            minimum_atoms: total_atoms,
            priority_atoms: 0,
            mass: 1,
        }
    }

    pub const fn total_atoms(self) -> u128 {
        self.total_atoms
    }

    pub const fn minimum_atoms(self) -> u128 {
        self.minimum_atoms
    }

    pub const fn priority_atoms(self) -> u128 {
        self.priority_atoms
    }

    pub const fn mass(self) -> u64 {
        self.mass
    }
}

/// Stateful conditions that skip a registered payment without changing the UTXO state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaymentNoEffect {
    DuplicateCanonical,
    InputUnavailable,
    OutsideValidityInterval,
}

impl PaymentNoEffect {
    pub const fn code(self) -> u8 {
        match self {
            Self::DuplicateCanonical => 1,
            Self::InputUnavailable => 2,
            Self::OutsideValidityInterval => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaymentOutcome {
    Applied(PaymentFee),
    NoEffect(PaymentNoEffect),
}

impl PaymentOutcome {
    pub const fn code(self) -> u8 {
        match self {
            Self::Applied(_) => 0,
            Self::NoEffect(reason) => reason.code(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaymentReceipt {
    transaction_id: Hash384,
    outcome: PaymentOutcome,
}

impl PaymentReceipt {
    pub(crate) const fn applied(transaction_id: Hash384, fee: PaymentFee) -> Self {
        Self {
            transaction_id,
            outcome: PaymentOutcome::Applied(fee),
        }
    }

    pub(crate) const fn no_effect(transaction_id: Hash384, reason: PaymentNoEffect) -> Self {
        Self {
            transaction_id,
            outcome: PaymentOutcome::NoEffect(reason),
        }
    }

    #[cfg(test)]
    pub(crate) const fn applied_for_test(transaction_id: Hash384, fee: PaymentFee) -> Self {
        Self {
            transaction_id,
            outcome: PaymentOutcome::Applied(fee),
        }
    }

    #[cfg(test)]
    pub(crate) const fn no_effect_for_test(transaction_id: Hash384) -> Self {
        Self {
            transaction_id,
            outcome: PaymentOutcome::NoEffect(PaymentNoEffect::DuplicateCanonical),
        }
    }

    pub const fn transaction_id(self) -> Hash384 {
        self.transaction_id
    }

    pub const fn outcome(self) -> PaymentOutcome {
        self.outcome
    }

    pub const fn code(self) -> u8 {
        self.outcome.code()
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PaymentError {
    #[error("payment belongs to another chain")]
    ChainMismatch,
    #[error("payment has another protocol version")]
    VersionMismatch,
    #[error("payment does not bind the active ledger rules")]
    RulesMismatch,
    #[error("native operation execution is not part of the payment primitive")]
    NonPayment,
    #[error("payment input is absent from its verified anchor state")]
    MissingAnchorInput,
    #[error("payment anchor belongs to another chain")]
    AnchorChainMismatch,
    #[error("payment anchor UTXO root does not match the supplied anchor state")]
    AnchorRootMismatch,
    #[error("payment anchor key-registry root does not match the supplied anchor state")]
    KeyRegistryAnchorRootMismatch,
    #[error("payment registration does not match the resolved work anchor")]
    AnchorMismatch,
    #[error("payment input value arithmetic overflowed")]
    InputValueOverflow,
    #[error("payment output value arithmetic overflowed")]
    OutputValueOverflow,
    #[error("released stake principal arithmetic overflowed")]
    ReleasedValueOverflow,
    #[error("locked stake principal arithmetic overflowed")]
    ReservedValueOverflow,
    #[error("payment outputs exceed its inputs")]
    InsufficientInputValue,
    #[error("payment fee arithmetic overflowed")]
    FeeOverflow,
    #[error("payment fee is below the active mass floor")]
    FeeTooLow,
    #[error("payment output index is outside the canonical range")]
    OutputIndexOverflow,
    #[error("payment output would overwrite a live record")]
    OutputCollision,
    #[error("payment registration belongs to another execution profile")]
    ContextMismatch,
    #[error("staged UTXO node conflicts with an existing node ID")]
    StagedNodeConflict,
    #[error("staged key-registry node conflicts with an existing node ID")]
    StagedKeyRegistryNodeConflict,
    #[error("payment aggregate arithmetic overflowed")]
    AggregateOverflow,
    #[error("a preflighted payment input disappeared while staging")]
    StagingInputUnavailable,
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error(transparent)]
    Mass(#[from] TransactionMassError),
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    KeyRegistry(#[from] KeyRegistryError),
}

/// Validates a payment against its historical anchor before it enters execution.
pub fn register_payment<U: UtxoNodeReader, K: KeyRegistryNodeReader>(
    transaction: WireTransaction,
    rules: PaymentRules,
    payment_anchor: PaymentAnchor,
    anchor: &UtxoMap,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
) -> Result<PaymentRegistration, PaymentError> {
    if transaction.body().transaction_type() != TransactionType::Payment {
        return Err(PaymentError::NonPayment);
    }
    let state = AnchoredPaymentState::new(anchor, utxo_reader, key_registry, key_registry_reader);
    register_anchored_transaction(AnchoredTransactionRequest::new(
        transaction,
        rules,
        payment_anchor,
        state,
    ))
}

/// Shared transparent-input admission for payment and native state transitions.
pub(crate) fn register_anchored_transaction<U: UtxoNodeReader, K: KeyRegistryNodeReader>(
    request: AnchoredTransactionRequest<'_, U, K>,
) -> Result<PaymentRegistration, PaymentError> {
    if request.payment_anchor.key_registry_root() != request.state.key_registry.root() {
        return Err(PaymentError::KeyRegistryAnchorRootMismatch);
    }
    let (anchor_inputs, fee) = validate_anchored_transaction(&request)?;
    let key_records = verify_anchored_input_authorizations(
        &request.transaction,
        &anchor_inputs,
        request.state.key_registry,
        request.state.key_registry_reader,
    )?;
    Ok(PaymentRegistration {
        transaction: request.transaction,
        anchor_inputs,
        key_records,
        anchor: request.payment_anchor,
        rules: request.rules,
        fee,
    })
}

fn validate_anchored_transaction<U: UtxoNodeReader, K>(
    request: &AnchoredTransactionRequest<'_, U, K>,
) -> Result<(Vec<AnchorInput>, PaymentFee), PaymentError> {
    request
        .transaction
        .validate(request.rules.ledger().transaction_limits())?;
    let body = request.transaction.body();
    if body.chain_id() != request.rules.chain_id() {
        return Err(PaymentError::ChainMismatch);
    }
    let signed_for = request
        .rules
        .signed_ledger_hash(body.protocol_version())
        .ok_or(PaymentError::VersionMismatch)?;
    if body.rules_hash() != signed_for {
        return Err(PaymentError::RulesMismatch);
    }
    if request.payment_anchor.resolved().chain_id() != request.rules.chain_id() {
        return Err(PaymentError::AnchorChainMismatch);
    }
    if request.payment_anchor.utxo_root() != request.state.utxos.root() {
        return Err(PaymentError::AnchorRootMismatch);
    }

    let mut anchor_inputs = Vec::with_capacity(body.inputs().len());
    for outpoint in body.inputs() {
        let record = request
            .state
            .utxos
            .get(request.state.utxo_reader, *outpoint)?
            .ok_or(PaymentError::MissingAnchorInput)?;
        anchor_inputs.push(AnchorInput {
            amount: record.amount(),
            lock: record.lock(),
        });
    }

    let fee = quote_spend(
        &request.transaction,
        &anchor_inputs,
        request.rules.ledger(),
        request.value_adjustment.reserved_atoms,
        request.value_adjustment.released_atoms,
    )?;
    Ok((anchor_inputs, fee))
}

fn quote_spend(
    transaction: &WireTransaction,
    inputs: &[AnchorInput],
    ledger: LedgerRules,
    reserved_atoms: u128,
    released_atoms: u128,
) -> Result<PaymentFee, PaymentError> {
    let input_total = inputs.iter().try_fold(0_u128, |total, input| {
        total
            .checked_add(input.amount)
            .ok_or(PaymentError::InputValueOverflow)
    })?;
    let available_atoms = input_total
        .checked_add(released_atoms)
        .ok_or(PaymentError::ReleasedValueOverflow)?;
    let output_total = transaction
        .body()
        .outputs()
        .iter()
        .try_fold(0_u128, |total, output| {
            total
                .checked_add(output.amount)
                .ok_or(PaymentError::OutputValueOverflow)
        })?
        .checked_add(reserved_atoms)
        .ok_or(PaymentError::ReservedValueOverflow)?;
    let total_atoms = available_atoms
        .checked_sub(output_total)
        .ok_or(PaymentError::InsufficientInputValue)?;
    let mass = ledger.mass_rules().mass(transaction)?;
    let minimum_atoms = u128::from(mass)
        .checked_mul(ledger.fee_rules().minimum_fee_per_mass)
        .ok_or(PaymentError::FeeOverflow)?;
    if total_atoms < minimum_atoms {
        return Err(PaymentError::FeeTooLow);
    }
    Ok(PaymentFee {
        total_atoms,
        minimum_atoms,
        priority_atoms: total_atoms
            .checked_sub(minimum_atoms)
            .ok_or(PaymentError::FeeOverflow)?,
        mass,
    })
}
