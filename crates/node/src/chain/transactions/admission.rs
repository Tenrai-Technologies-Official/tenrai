use super::{
    bootstrap::ChainStore,
    engine::{CutEngine, CutEngineError},
    mempool::MempoolFee,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    EvidenceAdmission, EvidenceVerificationContext, EvidenceVerificationError,
    FinalizedAnchorDerivationError, FinalizedAnchorDescriptor, FinalizedAnchorIndex, KeyRegistry,
    PaymentAnchor, PaymentAnchorError, PaymentError, PaymentFee, PaymentRules, PosState,
    PosStateError, ResolvedFinalizedState, ResolvedWorkAnchor, RuleSchedule, StakeAdmissionError,
    StakeAnchor, StakeAnchorError, TransactionType, WireTransaction, derive_finalized_anchor,
    register_payment, register_stake_operation_with_evidence_and_policy_at_execution_epoch,
};
use tenrai_traidag_storage::{
    FinalizedStateLocator, FinalizedStateStoreError, RocksEpochSnapshotResolverError,
    RocksEvidenceCommitteeResolver, StateNodeReader,
};
use thiserror::Error;

/// A local admission failure.
#[derive(Debug, Error)]
pub enum TransactionAdmissionError {
    #[error("a finalized work anchor is not available yet")]
    NoAnchor,
    #[error("the finalized state for the active work anchor is not available")]
    AnchorStateMissing,
    #[error("the active work anchor no longer matches finalized state")]
    AnchorMismatch,
    #[error("finalized state changed while the transaction was being checked")]
    SnapshotStale,
    #[error("the transaction validity interval has not opened at the next execution height")]
    NotYetValid,
    #[error("the transaction validity interval has already expired")]
    Expired,
    #[error("the finalized height cannot advance")]
    HeightOverflow,
    #[error("the finalized fee quote does not match the transaction mass")]
    FeeMassMismatch,
    #[error("the transaction admission was not validated")]
    Unvalidated,
    #[error(
        "the double-signature proof names a validator that is gone already, so it would change nothing"
    )]
    EvidenceSettled,
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Anchor(#[from] FinalizedAnchorDerivationError),
    #[error(transparent)]
    PaymentAnchor(#[from] PaymentAnchorError),
    #[error(transparent)]
    StakeAnchor(#[from] StakeAnchorError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(transparent)]
    Payment(#[from] PaymentError),
    #[error(transparent)]
    Stake(#[from] StakeAdmissionError),
    #[error(transparent)]
    EvidenceResolver(#[from] RocksEpochSnapshotResolverError),
}

/// A decoded transaction before it is tied to a finalized-state snapshot.
#[derive(Clone)]
pub(crate) struct TransactionCandidate {
    transaction: WireTransaction,
    wire_bytes: usize,
    submitted_here: bool,
}

/// A transaction checked against one immutable finalized-state snapshot.
pub(crate) struct PreparedTransactionAdmission {
    candidate: TransactionCandidate,
    /// Under the rules of the height the transaction can first execute at.
    mass: u64,
    /// Shared by the transactions of one batch.
    snapshot: Arc<TransactionAdmissionSnapshot>,
    fee: Option<MempoolFee>,
}

#[derive(Clone)]
struct TransactionAdmissionSnapshot {
    chain: ChainStore,
    active_anchor: FinalizedAnchorDescriptor,
    locator: FinalizedStateLocator,
    /// Resolved by an earlier transaction against the same anchor.
    context: Option<Arc<AdmissionContext>>,
    /// What resolving the context needs when no transaction did yet.
    anchors: Option<FinalizedAnchorIndex>,
    contexts: AdmissionContexts,
    payments: super::payment_checks::PaymentChecks,
}

impl TransactionAdmissionSnapshot {
    fn context(&self) -> Result<Arc<AdmissionContext>, CutEngineError> {
        let known = self
            .context
            .clone()
            .or_else(|| self.contexts.for_anchor(self.locator, self.active_anchor));
        if let Some(context) = known {
            return Ok(context);
        }
        let anchors = self
            .anchors
            .as_ref()
            .ok_or(TransactionAdmissionError::AnchorStateMissing)?;
        let context = Arc::new(AdmissionContext::resolve(
            &self.chain,
            self.locator,
            self.active_anchor,
            anchors,
        )?);
        self.contexts.keep(context.clone());
        Ok(context)
    }
}

#[cfg(test)]
thread_local! {
    /// Admission contexts this thread resolved from finalized state.
    pub(crate) static CONTEXT_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The validated finalized state shared by transactions at one admission anchor.
pub(crate) struct AdmissionContext {
    locator: FinalizedStateLocator,
    active_anchor: FinalizedAnchorDescriptor,
    resolved: ResolvedFinalizedState,
    resolved_anchor: ResolvedWorkAnchor,
}

impl AdmissionContext {
    fn resolve(
        chain: &ChainStore,
        locator: FinalizedStateLocator,
        active_anchor: FinalizedAnchorDescriptor,
        anchors: &FinalizedAnchorIndex,
    ) -> Result<Self, CutEngineError> {
        #[cfg(test)]
        CONTEXT_RESOLUTIONS.with(|resolutions| resolutions.set(resolutions.get() + 1));
        let rules = chain.rules();
        let view = chain
            .store()
            .finalized_state_at(chain.genesis(), rules, locator)
            .map_err(TransactionAdmissionError::from)?;
        let earliest_execution_height = view
            .head()
            .height()
            .checked_add(1)
            .ok_or(TransactionAdmissionError::HeightOverflow)?;
        let derived = derive_finalized_anchor(
            rules,
            view.resolved(),
            view.daa_record().map_err(TransactionAdmissionError::from)?,
        )
        .map_err(TransactionAdmissionError::from)?;
        if active_anchor != derived {
            return Err(TransactionAdmissionError::AnchorMismatch.into());
        }
        Ok(Self {
            locator,
            active_anchor,
            resolved: view.resolved(),
            resolved_anchor: anchors
                .resolve(active_anchor.work_ref(), earliest_execution_height)?,
        })
    }
}

/// The admission context of the anchor transactions were last checked against, shared by the
/// engine and its copies.
#[derive(Clone, Default)]
pub(crate) struct AdmissionContexts(Arc<Mutex<Option<Arc<AdmissionContext>>>>);

impl AdmissionContexts {
    fn for_anchor(
        &self,
        locator: FinalizedStateLocator,
        active_anchor: FinalizedAnchorDescriptor,
    ) -> Option<Arc<AdmissionContext>> {
        self.lock()
            .as_ref()
            .filter(|context| context.locator == locator && context.active_anchor == active_anchor)
            .cloned()
    }

    fn keep(&self, context: Arc<AdmissionContext>) {
        *self.lock() = Some(context);
    }

    fn lock(&self) -> MutexGuard<'_, Option<Arc<AdmissionContext>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Stateful transactions removed after a finalized-state change.
#[derive(Default)]
pub(crate) struct RevalidatedStatefulTransactions {
    expired: Vec<Hash384>,
    dropped: Vec<Hash384>,
}

impl RevalidatedStatefulTransactions {
    pub(crate) fn into_parts(self) -> (Vec<Hash384>, Vec<Hash384>) {
        (self.expired, self.dropped)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatefulMempoolDisposition {
    Expired,
    Dropped,
}

impl TransactionCandidate {
    pub(crate) fn from_wire(transaction: WireTransaction) -> Self {
        Self {
            wire_bytes: transaction.canonical_bytes().len(),
            transaction,
            submitted_here: false,
        }
    }

    /// Decodes within the bounds of any rule set; admission checks the rules of the height the
    /// transaction can execute at.
    pub(crate) fn decode(rules: RuleSchedule, bytes: &[u8]) -> Result<Self, CutEngineError> {
        let limits = rules
            .widest()
            .execution_rules()
            .ledger()
            .transaction_limits();
        let transaction = WireTransaction::from_bytes(bytes, limits)?;
        Ok(Self {
            transaction,
            wire_bytes: bytes.len(),
            submitted_here: false,
        })
    }

    /// A client handed it to this node, not a peer; its templates prefer it.
    pub(crate) fn submitted_here(self) -> Self {
        Self {
            submitted_here: true,
            ..self
        }
    }

    pub(crate) fn transaction_id(&self) -> Hash384 {
        self.transaction.transaction_id()
    }
}

impl PreparedTransactionAdmission {
    /// Runs stateful checks without holding the cut-engine lock.
    pub(crate) fn validate(mut self) -> Result<Self, CutEngineError> {
        let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
            tenrai_traidag::read_purpose::ReadPurpose::PoolCheck,
        );
        let fee =
            crate::chain::step_costs::timed(crate::chain::step_costs::Step::PoolCheck, || {
                validate_against_snapshot(&self.snapshot, &self.candidate.transaction)
            })?;
        if fee.mass() != self.mass {
            return Err(TransactionAdmissionError::FeeMassMismatch.into());
        }
        self.fee = Some(MempoolFee::new(fee.total_atoms(), fee.mass()));
        Ok(self)
    }

    fn active_anchor(&self) -> FinalizedAnchorDescriptor {
        self.snapshot.active_anchor
    }

    /// The state the transaction was checked on, once its anchor's context is resolved.
    fn checked_state(&self) -> Option<tenrai_traidag::StateCommitment> {
        let snapshot = &self.snapshot;
        snapshot
            .context
            .clone()
            .or_else(|| {
                snapshot
                    .contexts
                    .for_anchor(snapshot.locator, snapshot.active_anchor)
            })
            .map(|context| context.resolved.state())
    }
}

impl CutEngine {
    /// Fully validates a transaction against finalized state before pooling it.
    #[cfg(test)]
    pub(crate) fn admit_transaction_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<Hash384, CutEngineError> {
        let candidate = TransactionCandidate::decode(self.chain().rules(), bytes)?;
        let prepared = self.prepare_transaction_admission(candidate)?;
        self.commit_transaction_admission(prepared.validate()?)
    }

    /// Captures the small mutable context needed for deferred transaction checks.
    pub(crate) fn prepare_transaction_admission(
        &self,
        candidate: TransactionCandidate,
    ) -> Result<PreparedTransactionAdmission, CutEngineError> {
        let mass = self.admission_mass(&candidate)?;
        Ok(PreparedTransactionAdmission {
            candidate,
            mass,
            snapshot: Arc::new(self.transaction_admission_snapshot()?),
            fee: None,
        })
    }

    /// As `prepare_transaction_admission` for each of a batch, with the same checks in the same
    /// order; the first that gets that far takes the snapshot and the others share it.
    pub(crate) fn prepare_transaction_admissions(
        &self,
        candidates: Vec<TransactionCandidate>,
    ) -> Vec<Result<PreparedTransactionAdmission, CutEngineError>> {
        let mut shared = None;
        candidates
            .into_iter()
            .map(|candidate| {
                let mass = self.admission_mass(&candidate)?;
                let snapshot = match &shared {
                    Some(snapshot) => Arc::clone(snapshot),
                    None => {
                        Arc::clone(shared.insert(Arc::new(self.transaction_admission_snapshot()?)))
                    }
                };
                Ok(PreparedTransactionAdmission {
                    candidate,
                    mass,
                    snapshot,
                    fee: None,
                })
            })
            .collect()
    }

    fn admission_mass(&self, candidate: &TransactionCandidate) -> Result<u64, CutEngineError> {
        let anchor = self
            .work_anchor()
            .ok_or(TransactionAdmissionError::NoAnchor)?;
        let mass = self
            .chain()
            .rules()
            .at(anchor.finalized_height().saturating_add(1))
            .execution_rules()
            .ledger()
            .mass_rules()
            .mass(&candidate.transaction)?;
        self.mempool()
            .preflight(&candidate.transaction, candidate.wire_bytes, mass)?;
        Ok(mass)
    }

    fn transaction_admission_snapshot(
        &self,
    ) -> Result<TransactionAdmissionSnapshot, CutEngineError> {
        let active_anchor = self
            .work_anchor()
            .ok_or(TransactionAdmissionError::NoAnchor)?;
        let locator = self
            .anchor_locator(active_anchor.work_ref())
            .ok_or(TransactionAdmissionError::AnchorStateMissing)?;
        let contexts = self.admission_contexts().clone();
        let context = contexts.for_anchor(locator, active_anchor);
        Ok(TransactionAdmissionSnapshot {
            chain: self.chain().clone(),
            active_anchor,
            locator,
            anchors: context.is_none().then(|| self.pool().anchors().clone()),
            context,
            contexts,
            payments: self.payment_checks().clone(),
        })
    }

    /// Reserves a transaction only if the state snapshot still describes this tip.
    pub(crate) fn commit_transaction_admission(
        &mut self,
        prepared: PreparedTransactionAdmission,
    ) -> Result<Hash384, CutEngineError> {
        let fee = prepared.fee.ok_or(TransactionAdmissionError::Unvalidated)?;
        if self.work_anchor() != Some(prepared.active_anchor()) {
            return Err(TransactionAdmissionError::SnapshotStale.into());
        }
        // Its paths load ahead of its cut from the state it was checked on, without the store's
        // install lock.
        let warm = prepared.checked_state().map(|state| {
            let outputs =
                crate::chain::engine::warm_paths::touched_by([&prepared.candidate.transaction]);
            (state, outputs)
        });
        let transaction_id = self.accept_admitted_transaction(
            prepared.candidate.transaction,
            prepared.candidate.wire_bytes,
            prepared.mass,
            fee,
            prepared.candidate.submitted_here,
        )?;
        if let Some((state, outputs)) = warm {
            self.warm_ahead_of_cut(state, outputs);
        }
        Ok(transaction_id)
    }

    /// Removes native operations invalidated by a newly finalized anchor.
    pub(crate) fn revalidate_stateful_mempool(&mut self) -> RevalidatedStatefulTransactions {
        self.mempool_mut().invalidate_stateful_anchors();
        let Ok(snapshot) = self.transaction_admission_snapshot() else {
            return RevalidatedStatefulTransactions::default();
        };
        let candidates = self.mempool().stateful_transactions();
        let mut accepted = Vec::with_capacity(candidates.len());
        let mut rejected = RevalidatedStatefulTransactions::default();
        for (transaction_id, transaction) in candidates {
            match validate_against_snapshot(&snapshot, &transaction) {
                Ok(_) => accepted.push(transaction_id),
                Err(error) => match stateful_mempool_disposition(&error) {
                    Some(StatefulMempoolDisposition::Expired) => {
                        rejected.expired.push(transaction_id);
                    }
                    Some(StatefulMempoolDisposition::Dropped) => {
                        rejected.dropped.push(transaction_id);
                    }
                    None => {}
                },
            }
        }
        self.mempool_mut()
            .validate_stateful_at(accepted, snapshot.active_anchor.work_ref());
        self.mempool_mut()
            .release(rejected.expired.iter().chain(&rejected.dropped).copied());
        rejected
    }
}

fn stateful_mempool_disposition(error: &CutEngineError) -> Option<StatefulMempoolDisposition> {
    let CutEngineError::TransactionAdmission(error) = error else {
        return None;
    };
    match error {
        TransactionAdmissionError::Expired
        | TransactionAdmissionError::Stake(StakeAdmissionError::Evidence(
            EvidenceVerificationError::OutsideWindow,
        )) => Some(StatefulMempoolDisposition::Expired),
        TransactionAdmissionError::FeeMassMismatch
        | TransactionAdmissionError::EvidenceSettled
        | TransactionAdmissionError::Stake(
            StakeAdmissionError::MissingValidator
            | StakeAdmissionError::MissingPosition
            | StakeAdmissionError::DuplicateValidator
            | StakeAdmissionError::DuplicatePosition
            | StakeAdmissionError::ValidatorUnavailable
            | StakeAdmissionError::OwnerNonceMismatch
            | StakeAdmissionError::PositionNonceMismatch
            | StakeAdmissionError::SelfBondMinimum
            | StakeAdmissionError::DelegationMinimum,
        ) => Some(StatefulMempoolDisposition::Dropped),
        _ => None,
    }
}

fn validate_against_snapshot(
    snapshot: &TransactionAdmissionSnapshot,
    transaction: &WireTransaction,
) -> Result<PaymentFee, CutEngineError> {
    let schedule = snapshot.chain.rules();
    let store = snapshot.chain.store();
    let earliest_execution_height = snapshot
        .locator
        .height()
        .checked_add(1)
        .ok_or(TransactionAdmissionError::HeightOverflow)?;
    let profile = schedule.at(earliest_execution_height);
    if transaction.body().valid_from_height() > earliest_execution_height {
        return Err(TransactionAdmissionError::NotYetValid.into());
    }
    if transaction.body().valid_until_height() < earliest_execution_height {
        return Err(TransactionAdmissionError::Expired.into());
    }

    let context = snapshot.context()?;
    let state = context.resolved.state();
    let reader = store.state_nodes();
    let utxos = tenrai_traidag::UtxoMap::from_root(state.utxo().root());
    let keys = KeyRegistry::from_root(state.key_registry_root());
    let payment_anchor = PaymentAnchor::new(
        context.resolved_anchor,
        state.utxo().root(),
        state.key_registry_root(),
    )
    .map_err(TransactionAdmissionError::from)?;
    let rules = PaymentRules::from_execution_rules(profile.execution_rules());

    if transaction.body().transaction_type() == TransactionType::Payment {
        // A check that passed under the same rules and anchor gives the same answer.
        let witness_id = transaction.witness_id();
        if let Some(fee) = snapshot.payments.fee(witness_id, rules, payment_anchor) {
            return Ok(fee);
        }
        let fee =
            crate::chain::step_costs::timed(crate::chain::step_costs::Step::PoolPayment, || {
                register_payment(
                    transaction.clone(),
                    rules,
                    payment_anchor,
                    &utxos,
                    &reader,
                    &keys,
                    &reader,
                )
            })
            .map(|registration| registration.fee())
            .map_err(TransactionAdmissionError::from)?;
        snapshot
            .payments
            .note(witness_id, rules, payment_anchor, Some(fee));
        return Ok(fee);
    }

    let stake = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .map_err(TransactionAdmissionError::from)?;
    let stake_anchor = StakeAnchor::new(
        payment_anchor,
        state.validator_registry_root(),
        state.stake_state_root(),
    )
    .map_err(TransactionAdmissionError::from)?;
    let evidence_resolver = RocksEvidenceCommitteeResolver::new(
        store,
        schedule,
        snapshot.chain.genesis(),
        context.resolved,
        earliest_execution_height,
    )?;
    let registration = register_stake_operation_with_evidence_and_policy_at_execution_epoch(
        transaction.clone(),
        rules,
        profile.stake_admission_policy(),
        stake_anchor,
        &utxos,
        &stake,
        &reader,
        &keys,
        &reader,
        &reader,
        &reader,
        profile
            .epoch_rules()
            .epoch_at_finalized_height(earliest_execution_height),
        Some(EvidenceAdmission::Verify(EvidenceVerificationContext {
            rules: schedule,
            genesis: snapshot.chain.genesis(),
            evaluation_height: earliest_execution_height,
            resolver: &evidence_resolver,
        })),
    )
    .map_err(TransactionAdmissionError::from)?;
    require_evidence_target(
        registration
            .verified_equivocation()
            .map(|evidence| evidence.validator_id()),
        &stake,
        &reader,
    )?;
    Ok(registration.fee())
}

/// A proof stays valid after its signer was slashed and removed, but then runs without effect
/// and pays no fee, so its input stays unspent and the same proof could take the one evidence
/// place of every block for free. The pool only holds proofs against a signer that is still there.
fn require_evidence_target(
    validator_id: Option<Hash384>,
    stake: &PosState,
    reader: &StateNodeReader<'_>,
) -> Result<(), CutEngineError> {
    let Some(validator_id) = validator_id else {
        return Ok(());
    };
    match stake
        .validator(reader, validator_id)
        .map_err(TransactionAdmissionError::from)?
    {
        Some(_) => Ok(()),
        None => Err(TransactionAdmissionError::EvidenceSettled.into()),
    }
}

#[cfg(test)]
#[path = "../tests/execution/transaction_admission.rs"]
mod tests;
