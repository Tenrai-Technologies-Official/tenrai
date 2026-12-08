use super::{
    CutStateBatch, CutStateError, CutStateOperation, CutStateReceipt, PaymentError,
    PaymentRegistration, PaymentRules, register_payment,
};
use crate::{
    AnchorIndexError, EvidenceAdmission, EvidenceVerificationContext, EvidenceVerificationError,
    ExecutionError, ExecutionLimits, ExecutionRules, ExecutionRulesError, ExecutionSet,
    FinalizedAnchorIndex, FinalizedHead, KeyRegistry, KeyRegistryNodeReader, NativeOperation,
    PaymentAnchor, PaymentAnchorError, PosState, RegistrationQueue, ResolvedFinalizedState,
    ResolvedWorkAnchor, RuleSchedule, StakeAdmissionError, StakeAdmissionPolicy, StakeAnchor,
    StakeAnchorError, StakeRegistration, StateCommitment, TenQAnchor, TenQCache, TenQCacheKey,
    TransactionType, UtxoMap, UtxoNodeReader, WireTransaction, WorkBody, WorkHeader,
    WorkRegistrationError, patricia::NodeReader, select_execution_prefix, verify_equivocation,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicUsize, Ordering},
};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod operations;
pub use operations::*;

/// Header and body retained for a registered work block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkEnvelope {
    header: WorkHeader,
    body: WorkBody,
}

/// A bounded lookup set for the work bodies selected by an execution prefix.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkArtifacts {
    by_block_id: BTreeMap<Hash384, WorkEnvelope>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum WorkArtifactError {
    #[error("work artifacts repeat a block ID")]
    DuplicateBlock,
    #[error("work artifacts contain a block outside the committed execution set")]
    UnexpectedBlock,
    #[error("work artifacts omit a block in the committed execution set")]
    MissingBlock,
}

impl WorkEnvelope {
    pub fn new(header: WorkHeader, body: WorkBody) -> Self {
        Self { header, body }
    }

    pub fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub fn body(&self) -> &WorkBody {
        &self.body
    }

    pub fn block_id(&self) -> Hash384 {
        self.header.block_id()
    }
}

impl WorkArtifacts {
    /// Retains exactly the bodies committed by one execution set.
    pub fn for_execution(
        execution: &ExecutionSet,
        artifacts: impl IntoIterator<Item = WorkEnvelope>,
    ) -> Result<Self, WorkArtifactError> {
        let mut expected: BTreeSet<_> = execution.as_slice().iter().copied().collect();
        let mut by_block_id = BTreeMap::new();
        for artifact in artifacts {
            let block_id = artifact.block_id();
            if !expected.remove(&block_id) {
                if by_block_id.contains_key(&block_id) {
                    return Err(WorkArtifactError::DuplicateBlock);
                }
                return Err(WorkArtifactError::UnexpectedBlock);
            }
            if by_block_id.insert(block_id, artifact).is_some() {
                return Err(WorkArtifactError::DuplicateBlock);
            }
        }
        if !expected.is_empty() {
            return Err(WorkArtifactError::MissingBlock);
        }
        Ok(Self { by_block_id })
    }

    pub fn get(&self, block_id: Hash384) -> Option<&WorkEnvelope> {
        self.by_block_id.get(&block_id)
    }

    fn require_execution(&self, execution: &ExecutionSet) -> Result<(), WorkArtifactError> {
        if self.by_block_id.len() != execution.as_slice().len()
            || execution
                .as_slice()
                .iter()
                .any(|block_id| !self.by_block_id.contains_key(block_id))
        {
            return Err(WorkArtifactError::MissingBlock);
        }
        Ok(())
    }
}

/// Verified historical state needed to authorize one work-anchor's transactions.
pub struct HistoricalAnchorState<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    anchor: ResolvedWorkAnchor,
    head: FinalizedHead,
    state: StateCommitment,
    utxos: &'a UtxoMap,
    key_registry: &'a KeyRegistry,
    stakes: &'a PosState,
    utxo_reader: &'a U,
    key_registry_reader: &'a K,
    validator_reader: &'a V,
    position_reader: &'a P,
}

/// Historical states keyed by finalized work reference.
pub struct HistoricalAnchorStates<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    by_work_ref: BTreeMap<Hash384, HistoricalAnchorState<'a, U, K, V, P>>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum HistoricalAnchorStateError {
    #[error("historical state head belongs to another chain")]
    HeadChain,
    #[error("historical state head does not match the resolved anchor")]
    HeadAnchor,
    #[error("historical state head does not commit to its state")]
    HeadState,
    #[error("historical UTXO map does not match the committed state")]
    UtxoRoot,
    #[error("historical UTXO total does not match the committed state")]
    UtxoValue,
    #[error("historical key registry does not match the committed state")]
    KeyRegistryRoot,
    #[error("historical validator registry does not match the committed state")]
    ValidatorRoot,
    #[error("historical stake map does not match the committed state")]
    StakeRoot,
    #[error("historical state repeats a work anchor")]
    DuplicateAnchor,
    #[error("work execution is missing the resolved historical anchor state")]
    MissingAnchor,
    #[error("historical state does not match the resolved work anchor")]
    AnchorMismatch,
    #[error("historical states include an anchor not used by this execution")]
    UnexpectedAnchor,
    #[error("historical UTXO commitment could not be read")]
    UtxoCommitment,
}

/// Authorization context bound to one immutable finalized work anchor.
pub struct AnchoredWorkAuthorization<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    payment_rules: PaymentRules,
    stake_admission: StakeAdmissionPolicy,
    execution_epoch: u64,
    payment_anchor: PaymentAnchor,
    stake_anchor: StakeAnchor,
    utxos: &'a UtxoMap,
    key_registry: &'a KeyRegistry,
    stakes: &'a PosState,
    utxo_reader: &'a U,
    key_registry_reader: &'a K,
    validator_reader: &'a V,
    position_reader: &'a P,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AnchoredWorkAuthorizationError {
    #[error(transparent)]
    HistoricalState(#[from] HistoricalAnchorStateError),
    #[error(transparent)]
    PaymentAnchor(#[from] PaymentAnchorError),
    #[error(transparent)]
    StakeAnchor(#[from] StakeAnchorError),
    #[error(transparent)]
    Payment(#[from] PaymentError),
    #[error(transparent)]
    Stake(#[from] StakeAdmissionError),
}

impl<'a, U, K, V, P> HistoricalAnchorState<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        anchor: ResolvedWorkAnchor,
        finalized: ResolvedFinalizedState,
        utxos: &'a UtxoMap,
        key_registry: &'a KeyRegistry,
        stakes: &'a PosState,
        utxo_reader: &'a U,
        key_registry_reader: &'a K,
        validator_reader: &'a V,
        position_reader: &'a P,
    ) -> Result<Self, HistoricalAnchorStateError> {
        let head = finalized.head();
        let state = finalized.state();
        if head.chain_id() != anchor.chain_id() {
            return Err(HistoricalAnchorStateError::HeadChain);
        }
        if head.cut_id() != anchor.finalized_cut_id() || head.height() != anchor.finalized_height()
        {
            return Err(HistoricalAnchorStateError::HeadAnchor);
        }
        if head.state_root() != state.root() || state.height() != head.height() {
            return Err(HistoricalAnchorStateError::HeadState);
        }
        let utxo_commitment = utxos
            .commitment(utxo_reader)
            .map_err(|_| HistoricalAnchorStateError::UtxoCommitment)?;
        if state.utxo().root() != utxo_commitment.root() {
            return Err(HistoricalAnchorStateError::UtxoRoot);
        }
        if state.utxo().subtotal() != utxo_commitment.subtotal() {
            return Err(HistoricalAnchorStateError::UtxoValue);
        }
        if state.key_registry_root() != key_registry.root() {
            return Err(HistoricalAnchorStateError::KeyRegistryRoot);
        }
        if state.validator_registry_root() != stakes.validator_registry_root() {
            return Err(HistoricalAnchorStateError::ValidatorRoot);
        }
        if state.stake_state_root() != stakes.stake_state_root() {
            return Err(HistoricalAnchorStateError::StakeRoot);
        }
        Ok(Self {
            anchor,
            head,
            state,
            utxos,
            key_registry,
            stakes,
            utxo_reader,
            key_registry_reader,
            validator_reader,
            position_reader,
        })
    }

    fn check_rules(&self, rules: RuleSchedule) -> Result<(), HistoricalAnchorStateError> {
        if rules.of_head(self.head).is_none() || self.state.rules() != self.head.rules() {
            return Err(HistoricalAnchorStateError::HeadState);
        }
        Ok(())
    }

    /// Builds authorization state for work anchored to this finalized cut. `block_rules` are
    /// those of the cut that registers the work; the anchor may be the last cut before them.
    pub fn authorization_context(
        &self,
        rules: RuleSchedule,
        block_rules: ExecutionRules,
        stake_admission: StakeAdmissionPolicy,
        execution_epoch: u64,
    ) -> Result<AnchoredWorkAuthorization<'a, U, K, V, P>, AnchoredWorkAuthorizationError> {
        self.check_rules(rules)?;
        let payment_anchor =
            PaymentAnchor::new(self.anchor, self.utxos.root(), self.key_registry.root())?;
        let stake_anchor = StakeAnchor::new(
            payment_anchor,
            self.stakes.validator_registry_root(),
            self.stakes.stake_state_root(),
        )?;
        Ok(AnchoredWorkAuthorization {
            payment_rules: PaymentRules::from_execution_rules(block_rules),
            stake_admission,
            execution_epoch,
            payment_anchor,
            stake_anchor,
            utxos: self.utxos,
            key_registry: self.key_registry,
            stakes: self.stakes,
            utxo_reader: self.utxo_reader,
            key_registry_reader: self.key_registry_reader,
            validator_reader: self.validator_reader,
            position_reader: self.position_reader,
        })
    }
}

impl<'a, U, K, V, P> AnchoredWorkAuthorization<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    /// The rules payments are checked under; with the anchor they make the whole context of a
    /// payment check besides the transaction.
    pub const fn payment_rules(&self) -> PaymentRules {
        self.payment_rules
    }

    /// The anchor payments are checked against, naming the UTXO and key registry roots read.
    pub const fn payment_anchor(&self) -> PaymentAnchor {
        self.payment_anchor
    }

    /// Checks one transaction without reserving inputs or changing state.
    pub fn validate_transaction(
        &self,
        transaction: &WireTransaction,
    ) -> Result<(), AnchoredWorkAuthorizationError> {
        self.prepare_transaction_with_evidence(transaction.clone(), None)
            .map(|_| ())
    }

    pub fn validate_transaction_with_evidence(
        &self,
        transaction: &WireTransaction,
        evidence_admission: Option<EvidenceAdmission<'_>>,
    ) -> Result<(), AnchoredWorkAuthorizationError> {
        self.prepare_transaction_with_evidence(transaction.clone(), evidence_admission)
            .map(|_| ())
    }

    /// Checks every transaction against this immutable anchor.
    pub fn validate_body_authorizations(
        &self,
        body: &WorkBody,
    ) -> Result<(), AnchoredWorkAuthorizationError> {
        for transaction in body.transactions() {
            self.validate_transaction(transaction)?;
        }
        Ok(())
    }

    fn prepare_transaction_with_evidence(
        &self,
        transaction: WireTransaction,
        evidence_admission: Option<EvidenceAdmission<'_>>,
    ) -> Result<PreparedTransparentOperation, AnchoredWorkAuthorizationError> {
        if transaction.body().transaction_type() == TransactionType::Payment {
            return Ok(PreparedTransparentOperation::Payment(Box::new(
                register_payment(
                    transaction,
                    self.payment_rules,
                    self.payment_anchor,
                    self.utxos,
                    self.utxo_reader,
                    self.key_registry,
                    self.key_registry_reader,
                )?,
            )));
        }

        Ok(PreparedTransparentOperation::Stake(Box::new(
            crate::register_stake_operation_with_evidence_and_policy_at_execution_epoch(
                transaction,
                self.payment_rules,
                self.stake_admission,
                self.stake_anchor,
                self.utxos,
                self.stakes,
                self.utxo_reader,
                self.key_registry,
                self.key_registry_reader,
                self.validator_reader,
                self.position_reader,
                self.execution_epoch,
                evidence_admission,
            )?,
        )))
    }
}

impl<'a, U, K, V, P> HistoricalAnchorStates<'a, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    pub fn new(
        states: impl IntoIterator<Item = HistoricalAnchorState<'a, U, K, V, P>>,
    ) -> Result<Self, HistoricalAnchorStateError> {
        let mut by_work_ref = BTreeMap::new();
        for state in states {
            if by_work_ref.insert(state.anchor.work_ref(), state).is_some() {
                return Err(HistoricalAnchorStateError::DuplicateAnchor);
            }
        }
        Ok(Self { by_work_ref })
    }

    fn get(
        &self,
        anchor: ResolvedWorkAnchor,
    ) -> Result<&HistoricalAnchorState<'a, U, K, V, P>, HistoricalAnchorStateError> {
        let state = self
            .by_work_ref
            .get(&anchor.work_ref())
            .ok_or(HistoricalAnchorStateError::MissingAnchor)?;
        if state.anchor != anchor {
            return Err(HistoricalAnchorStateError::AnchorMismatch);
        }
        Ok(state)
    }

    fn require_exact(
        &self,
        expected: &BTreeSet<Hash384>,
    ) -> Result<(), HistoricalAnchorStateError> {
        if self.by_work_ref.len() != expected.len()
            || self
                .by_work_ref
                .keys()
                .any(|work_ref| !expected.contains(work_ref))
        {
            return Err(HistoricalAnchorStateError::UnexpectedAnchor);
        }
        Ok(())
    }
}

/// TenQ caches supplied by the node for the epochs represented in an execution set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TenQExecutionCaches {
    by_key: BTreeMap<TenQCacheKey, TenQCache>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum TenQExecutionCacheError {
    #[error("execution caches repeat a TenQ epoch key")]
    DuplicateKey,
    #[error("work execution is missing the TenQ cache for its finalized anchor")]
    MissingCache,
}

impl TenQExecutionCaches {
    pub fn new(
        caches: impl IntoIterator<Item = TenQCache>,
    ) -> Result<Self, TenQExecutionCacheError> {
        let mut by_key = BTreeMap::new();
        for cache in caches {
            if by_key.insert(cache.key(), cache).is_some() {
                return Err(TenQExecutionCacheError::DuplicateKey);
            }
        }
        Ok(Self { by_key })
    }

    fn get(&self, anchor: TenQAnchor) -> Result<&TenQCache, TenQExecutionCacheError> {
        self.by_key
            .get(&TenQCacheKey::from_anchor(anchor))
            .ok_or(TenQExecutionCacheError::MissingCache)
    }
}

#[cfg(test)]
#[path = "tests/work_execution.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/work_execution_duplicate.rs"]
mod duplicate_tests;

#[cfg(test)]
#[path = "tests/work_execution_order.rs"]
mod order_tests;
