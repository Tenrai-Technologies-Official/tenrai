use super::evidence::{
    EvidenceCandidate, EvidenceInspection, inspect_equivocation, verify_work_equivocation,
};
use super::{
    EvidenceCommitteeResolver, EvidenceVerificationError, PosState, StakeAdmissionPolicy,
    StakeAdmissionPolicyError, StakeAnchor, ValidatorLifecycle, VerifiedEquivocation,
    stake_position_id, validator_id, verify_equivocation,
};
use crate::state::{
    AnchoredPaymentState, AnchoredTransactionRequest, AnchoredValueAdjustment,
    register_anchored_transaction,
};
use crate::{
    KeyRegistry, KeyRegistryNodeReader, KeyRegistryRecord, Mldsa65KeyResolver, NativeOperation,
    OperationAuthorityTarget, OperationAuthorizationError, PaymentError, PaymentRegistration,
    PaymentRules, UtxoMap, UtxoNodeReader, ValidatorOverlayEndpoint, WireTransaction,
    patricia::NodeReader, verify_operation_authorizations_with_resolver,
};
use std::collections::BTreeMap;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use thiserror::Error;

mod operations;
use operations::*;

/// A native operation whose transparent inputs and anchored state were verified together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeRegistration {
    transaction: PaymentRegistration,
    key_records: Vec<KeyRegistryRecord>,
    anchor: StakeAnchor,
    reserved_principal: u128,
    released_principal: u128,
    evidence: EvidenceDisposition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum EvidenceDisposition {
    None,
    Candidate(EvidenceCandidate),
    OutsideWindow,
    Deferred,
    Verified(VerifiedEquivocation),
}

impl StakeRegistration {
    pub fn transaction(&self) -> &WireTransaction {
        self.transaction.transaction()
    }

    pub const fn anchor(&self) -> StakeAnchor {
        self.anchor
    }

    pub const fn fee(&self) -> crate::PaymentFee {
        self.transaction.fee()
    }

    pub const fn reserved_principal(&self) -> u128 {
        self.reserved_principal
    }

    pub const fn released_principal(&self) -> u128 {
        self.released_principal
    }

    pub fn verified_equivocation(&self) -> Option<&VerifiedEquivocation> {
        match &self.evidence {
            EvidenceDisposition::Verified(evidence) => Some(evidence),
            EvidenceDisposition::None
            | EvidenceDisposition::Candidate(_)
            | EvidenceDisposition::OutsideWindow
            | EvidenceDisposition::Deferred => None,
        }
    }

    pub(crate) const fn evidence_deferred(&self) -> bool {
        matches!(&self.evidence, EvidenceDisposition::Deferred)
    }

    pub(crate) const fn evidence_outside_window(&self) -> bool {
        matches!(&self.evidence, EvidenceDisposition::OutsideWindow)
    }

    pub(crate) const fn evidence_candidate_validator_id(&self) -> Option<Hash384> {
        match &self.evidence {
            EvidenceDisposition::Candidate(candidate) => Some((*candidate).validator_id()),
            EvidenceDisposition::None
            | EvidenceDisposition::OutsideWindow
            | EvidenceDisposition::Deferred
            | EvidenceDisposition::Verified(_) => None,
        }
    }

    pub(crate) fn with_verified_equivocation(
        &self,
        evidence: VerifiedEquivocation,
    ) -> Result<Self, EvidenceVerificationError> {
        let EvidenceDisposition::Candidate(candidate) = &self.evidence else {
            return Err(EvidenceVerificationError::Identity);
        };
        if !evidence.matches_candidate(*candidate) {
            return Err(EvidenceVerificationError::Identity);
        }
        let mut registration = self.clone();
        registration.evidence = EvidenceDisposition::Verified(evidence);
        Ok(registration)
    }

    #[cfg(test)]
    pub(crate) fn with_candidate_for_test(mut self, evidence: &VerifiedEquivocation) -> Self {
        self.evidence =
            EvidenceDisposition::Candidate(EvidenceCandidate::from_verified_for_test(evidence));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_verified_equivocation_for_test(
        mut self,
        evidence: VerifiedEquivocation,
    ) -> Self {
        self.evidence = EvidenceDisposition::Verified(evidence);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_outside_window_for_test(mut self) -> Self {
        self.evidence = EvidenceDisposition::OutsideWindow;
        self
    }

    pub(crate) fn payment_registration(&self) -> &PaymentRegistration {
        &self.transaction
    }

    pub(crate) fn key_records(&self) -> &[KeyRegistryRecord] {
        &self.key_records
    }
}

/// Historical committee context injected by the canonical chain/storage path.
#[derive(Clone, Copy)]
pub struct EvidenceVerificationContext<'a> {
    pub rules: crate::RuleSchedule,
    pub genesis: crate::GenesisDescriptor,
    pub evaluation_height: u64,
    /// Shared by the threads that prepare a prefix's blocks.
    pub resolver: &'a (dyn EvidenceCommitteeResolver + Sync),
}

/// Evidence handling selected by the canonical caller.
#[derive(Clone, Copy)]
pub enum EvidenceAdmission<'a> {
    Verify(EvidenceVerificationContext<'a>),
    /// Raw work can carry evidence whose window has permanently closed without applying it.
    VerifyWork(EvidenceVerificationContext<'a>),
    Inspect(EvidenceVerificationContext<'a>),
    Deferred,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakeAdmissionError {
    #[error("payment transactions use the payment admission path")]
    PaymentTransaction,
    #[error("private funding transactions are admitted only by the private lane")]
    PrivateEnterTransaction,
    #[error("native evidence operation requires a canonical historical committee resolver")]
    EvidenceInactive,
    #[error("stake anchor validator registry root does not match the supplied state")]
    ValidatorRootMismatch,
    #[error("stake anchor position root does not match the supplied state")]
    PositionRootMismatch,
    #[error("validator is absent from the anchored registry")]
    MissingValidator,
    #[error("stake position is absent from the anchored state")]
    MissingPosition,
    #[error("validator registration already exists in the anchored state")]
    DuplicateValidator,
    #[error("validator endpoint identity is already reserved in the anchored state")]
    DuplicateValidatorEndpoint,
    #[error("stake position already exists in the anchored state")]
    DuplicatePosition,
    #[error("validator is not accepting new delegation")]
    ValidatorUnavailable,
    #[error("validator owner nonce does not match the anchored record")]
    OwnerNonceMismatch,
    #[error("validator consensus-key version does not match the anchored record")]
    ConsensusKeyVersionMismatch,
    #[error("validator consensus public key does not match the anchored record")]
    ConsensusPublicKeyMismatch,
    #[error("validator heartbeat epoch does not match the anchored record")]
    HeartbeatEpochMismatch,
    #[error("heartbeat admission requires its candidate execution epoch")]
    HeartbeatExecutionEpochRequired,
    #[error("heartbeat does not advance the candidate execution epoch")]
    HeartbeatNotAdvanceable,
    #[error("stake position nonce does not match the anchored record")]
    PositionNonceMismatch,
    #[error("validator self-bond is below the consensus minimum")]
    SelfBondMinimum,
    #[error("delegation is below the consensus minimum")]
    DelegationMinimum,
    #[error("validator commission is outside the consensus range")]
    CommissionBps,
    #[error(transparent)]
    Payment(#[from] PaymentError),
    #[error(transparent)]
    PosState(#[from] super::PosStateError),
    #[error(transparent)]
    Authorization(#[from] OperationAuthorizationError),
    #[error(transparent)]
    Evidence(#[from] EvidenceVerificationError),
    #[error(transparent)]
    StakeAdmissionPolicy(#[from] StakeAdmissionPolicyError),
}

#[allow(clippy::too_many_arguments)]
pub fn register_stake_operation<
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
>(
    transaction: WireTransaction,
    rules: PaymentRules,
    anchor: StakeAnchor,
    anchor_utxos: &UtxoMap,
    anchor_state: &PosState,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    validator_reader: &V,
    position_reader: &P,
) -> Result<StakeRegistration, StakeAdmissionError> {
    register_stake_operation_with_evidence(
        transaction,
        rules,
        anchor,
        anchor_utxos,
        anchor_state,
        utxo_reader,
        key_registry,
        key_registry_reader,
        validator_reader,
        position_reader,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn register_stake_operation_with_evidence<
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
>(
    transaction: WireTransaction,
    rules: PaymentRules,
    anchor: StakeAnchor,
    anchor_utxos: &UtxoMap,
    anchor_state: &PosState,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    validator_reader: &V,
    position_reader: &P,
    evidence_admission: Option<EvidenceAdmission<'_>>,
) -> Result<StakeRegistration, StakeAdmissionError> {
    register_stake_operation_with_evidence_and_policy(
        transaction,
        rules,
        StakeAdmissionPolicy::tenrai(),
        anchor,
        anchor_utxos,
        anchor_state,
        utxo_reader,
        key_registry,
        key_registry_reader,
        validator_reader,
        position_reader,
        evidence_admission,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn register_stake_operation_with_evidence_and_policy<
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
>(
    transaction: WireTransaction,
    rules: PaymentRules,
    stake_admission: StakeAdmissionPolicy,
    anchor: StakeAnchor,
    anchor_utxos: &UtxoMap,
    anchor_state: &PosState,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    validator_reader: &V,
    position_reader: &P,
    evidence_admission: Option<EvidenceAdmission<'_>>,
) -> Result<StakeRegistration, StakeAdmissionError> {
    register_stake_operation_with_evidence_and_policy_inner(
        transaction,
        rules,
        stake_admission,
        anchor,
        anchor_utxos,
        anchor_state,
        utxo_reader,
        key_registry,
        key_registry_reader,
        validator_reader,
        position_reader,
        None,
        evidence_admission,
    )
}

/// Registers a native operation against a known candidate execution epoch.
#[allow(clippy::too_many_arguments)]
pub fn register_stake_operation_with_evidence_and_policy_at_execution_epoch<
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
>(
    transaction: WireTransaction,
    rules: PaymentRules,
    stake_admission: StakeAdmissionPolicy,
    anchor: StakeAnchor,
    anchor_utxos: &UtxoMap,
    anchor_state: &PosState,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    validator_reader: &V,
    position_reader: &P,
    execution_epoch: u64,
    evidence_admission: Option<EvidenceAdmission<'_>>,
) -> Result<StakeRegistration, StakeAdmissionError> {
    register_stake_operation_with_evidence_and_policy_inner(
        transaction,
        rules,
        stake_admission,
        anchor,
        anchor_utxos,
        anchor_state,
        utxo_reader,
        key_registry,
        key_registry_reader,
        validator_reader,
        position_reader,
        Some(execution_epoch),
        evidence_admission,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_stake_operation_with_evidence_and_policy_inner<
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
>(
    transaction: WireTransaction,
    rules: PaymentRules,
    stake_admission: StakeAdmissionPolicy,
    anchor: StakeAnchor,
    anchor_utxos: &UtxoMap,
    anchor_state: &PosState,
    utxo_reader: &U,
    key_registry: &KeyRegistry,
    key_registry_reader: &K,
    validator_reader: &V,
    position_reader: &P,
    execution_epoch: Option<u64>,
    evidence_admission: Option<EvidenceAdmission<'_>>,
) -> Result<StakeRegistration, StakeAdmissionError> {
    match transaction.body().transaction_type() {
        crate::TransactionType::Payment => return Err(StakeAdmissionError::PaymentTransaction),
        crate::TransactionType::PrivateEnter | crate::TransactionType::PrivateRegister => {
            return Err(StakeAdmissionError::PrivateEnterTransaction);
        }
        _ => {}
    }
    stake_admission.validate()?;
    if anchor.validator_registry_root() != anchor_state.validator_registry_root() {
        return Err(StakeAdmissionError::ValidatorRootMismatch);
    }
    if anchor.stake_state_root() != anchor_state.stake_state_root() {
        return Err(StakeAdmissionError::PositionRootMismatch);
    }

    let operation = transaction
        .body()
        .operation()
        .expect("validated native transaction has an operation");
    validate_stake_admission(operation, stake_admission)?;
    validate_heartbeat_execution_epoch(operation, execution_epoch)?;
    let evidence = match operation {
        NativeOperation::Evidence { evidence } => {
            match evidence_admission.ok_or(StakeAdmissionError::EvidenceInactive)? {
                EvidenceAdmission::Verify(context) => {
                    EvidenceDisposition::Verified(verify_equivocation(
                        context.rules,
                        context.genesis,
                        context.evaluation_height,
                        context.resolver,
                        evidence,
                    )?)
                }
                EvidenceAdmission::VerifyWork(context) => verify_work_equivocation(
                    context.rules,
                    context.genesis,
                    context.evaluation_height,
                    context.resolver,
                    evidence,
                )?
                .map_or(
                    EvidenceDisposition::OutsideWindow,
                    EvidenceDisposition::Verified,
                ),
                EvidenceAdmission::Inspect(context) => {
                    match inspect_equivocation(
                        context.rules,
                        context.genesis,
                        context.evaluation_height,
                        context.resolver,
                        evidence,
                    )? {
                        EvidenceInspection::Candidate(candidate) => {
                            EvidenceDisposition::Candidate(candidate)
                        }
                        EvidenceInspection::OutsideWindow => EvidenceDisposition::OutsideWindow,
                    }
                }
                EvidenceAdmission::Deferred => EvidenceDisposition::Deferred,
            }
        }
        _ => EvidenceDisposition::None,
    };
    let (target, reserved_principal, released_principal) = operation_terms(
        operation,
        transaction.body().chain_id(),
        transaction.transaction_id(),
        anchor_state,
        validator_reader,
        position_reader,
    )?;
    let payment_state =
        AnchoredPaymentState::new(anchor_utxos, utxo_reader, key_registry, key_registry_reader);
    let admission =
        AnchoredTransactionRequest::new(transaction, rules, anchor.payment(), payment_state)
            .with_value_adjustment(AnchoredValueAdjustment::new(
                reserved_principal,
                released_principal,
            ));
    let admitted = register_anchored_transaction(admission)?;
    let operation_records = verify_operation_authorization(
        admitted.transaction(),
        target,
        key_registry,
        key_registry_reader,
        admitted.key_records(),
    )?;
    let mut key_records = admitted.key_records().to_vec();
    key_records.extend(operation_records);
    Ok(StakeRegistration {
        transaction: admitted,
        key_records,
        anchor,
        reserved_principal,
        released_principal,
        evidence,
    })
}

fn validate_heartbeat_execution_epoch(
    operation: &NativeOperation,
    execution_epoch: Option<u64>,
) -> Result<(), StakeAdmissionError> {
    let NativeOperation::Heartbeat {
        expected_heartbeat_epoch,
        ..
    } = operation
    else {
        return Ok(());
    };
    let execution_epoch =
        execution_epoch.ok_or(StakeAdmissionError::HeartbeatExecutionEpochRequired)?;
    if execution_epoch <= *expected_heartbeat_epoch {
        return Err(StakeAdmissionError::HeartbeatNotAdvanceable);
    }
    Ok(())
}

fn validate_stake_admission(
    operation: &NativeOperation,
    stake_admission: StakeAdmissionPolicy,
) -> Result<(), StakeAdmissionError> {
    match operation {
        NativeOperation::Register {
            self_bond_amount, ..
        } if !stake_admission.meets_self_bond_minimum(*self_bond_amount) => {
            Err(StakeAdmissionError::SelfBondMinimum)
        }
        NativeOperation::Bond { amount, .. }
            if !stake_admission.meets_delegation_minimum(*amount) =>
        {
            Err(StakeAdmissionError::DelegationMinimum)
        }
        NativeOperation::Register { commission_bps, .. }
        | NativeOperation::Commission { commission_bps, .. }
            if !stake_admission.valid_validator_commission_bps(*commission_bps) =>
        {
            Err(StakeAdmissionError::CommissionBps)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "tests/admission.rs"]
mod tests;
