use super::*;

/// A transaction registered from a body in canonical body order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreparedTransparentOperation {
    Payment(Box<PaymentRegistration>),
    Stake(Box<StakeRegistration>),
    DuplicatePayment(Hash384),
    DuplicateStake(Hash384),
}

impl PreparedTransparentOperation {
    pub(super) fn transaction_id(&self) -> Hash384 {
        match self {
            Self::Payment(registration) => registration.transaction().transaction_id(),
            Self::Stake(registration) => registration.transaction().transaction_id(),
            Self::DuplicatePayment(transaction_id) | Self::DuplicateStake(transaction_id) => {
                *transaction_id
            }
        }
    }

    fn is_control_evidence(&self) -> bool {
        matches!(
            self,
            Self::Stake(registration)
                if matches!(
                    registration.transaction().body().operation(),
                    Some(NativeOperation::Evidence { .. })
                )
        )
    }

    fn cut_operation(&self, anchor: ResolvedWorkAnchor) -> CutStateOperation<'_> {
        match self {
            Self::Payment(registration) => CutStateOperation::Payment {
                registration: registration.as_ref(),
                expected_anchor: anchor,
            },
            Self::Stake(registration) => CutStateOperation::Stake {
                registration: registration.as_ref(),
                expected_anchor: anchor,
            },
            Self::DuplicatePayment(transaction_id) => CutStateOperation::DuplicatePayment {
                transaction_id: *transaction_id,
            },
            Self::DuplicateStake(transaction_id) => CutStateOperation::DuplicateStake {
                transaction_id: *transaction_id,
            },
        }
    }
}

/// One revalidated work block ready for the shared transparent state batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedTransparentWork {
    pub(super) block_id: Hash384,
    pub(super) anchor: ResolvedWorkAnchor,
    pub(super) operations: Vec<PreparedTransparentOperation>,
}

impl PreparedTransparentWork {
    pub const fn block_id(&self) -> Hash384 {
        self.block_id
    }

    pub const fn anchor(&self) -> ResolvedWorkAnchor {
        self.anchor
    }

    pub fn operations(&self) -> &[PreparedTransparentOperation] {
        &self.operations
    }
}

/// Receipts retain each work body's transaction order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransparentWorkReceipt {
    pub(super) block_id: Hash384,
    pub(super) receipts: Vec<CutStateReceipt>,
}

impl TransparentWorkReceipt {
    pub const fn block_id(&self) -> Hash384 {
        self.block_id
    }

    pub fn receipts(&self) -> &[CutStateReceipt] {
        &self.receipts
    }

    #[cfg(test)]
    pub(crate) const fn for_test(block_id: Hash384, receipts: Vec<CutStateReceipt>) -> Self {
        Self { block_id, receipts }
    }
}

/// Prepared transparent work for one cut candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedTransparentExecution {
    pub(super) execution_id: Hash384,
    pub(super) predecessor: ResolvedFinalizedState,
    pub(super) height: u64,
    pub(super) execution_epoch: u64,
    pub(super) works: Vec<PreparedTransparentWork>,
}

#[derive(Debug, Error)]
pub enum TransparentWorkPreparationError {
    #[error(transparent)]
    Execution(#[from] ExecutionError),
    #[error(transparent)]
    WorkArtifact(#[from] WorkArtifactError),
    #[error("the predecessor state does not commit to the supplied execution queue")]
    QueueRootMismatch,
    #[error("the predecessor does not match the active execution rules")]
    PredecessorIdentity,
    #[error("the evidence verifier belongs to another execution profile")]
    EvidenceProfile,
    #[error("the evidence verifier belongs to another execution height")]
    EvidenceHeight,
    #[error("the predecessor height cannot advance")]
    HeightOverflow,
    #[error("execution is missing the header and body for a queued work block")]
    MissingWorkArtifact,
    #[error("work artifact header does not match the queued block ID")]
    BlockIdMismatch,
    #[error("work artifact reference does not match the queued registration")]
    WorkReferenceMismatch,
    #[error("revalidated work does not reproduce its queued registration")]
    RegistrationMismatch,
    #[error(transparent)]
    Anchor(#[from] AnchorIndexError),
    #[error(transparent)]
    HistoricalState(#[from] HistoricalAnchorStateError),
    #[error(transparent)]
    Authorization(#[from] AnchoredWorkAuthorizationError),
    #[error(transparent)]
    TenQCache(#[from] TenQExecutionCacheError),
    #[error(transparent)]
    Registration(#[from] WorkRegistrationError),
    #[error(transparent)]
    Rules(#[from] ExecutionRulesError),
}

#[derive(Debug, Error)]
pub enum TransparentWorkExecutionError {
    #[error("the state batch has another finalized height")]
    BatchHeight,
    #[error("the state batch has another execution epoch")]
    BatchEpoch,
    #[error("the state batch starts from another committed state")]
    BatchBaseState,
    #[error("transparent work execution requires a fresh state batch")]
    BatchNotPristine,
    #[error("evidence execution requires its historical verification context")]
    EvidenceContext,
    #[error("prepared evidence does not match its native operation")]
    EvidenceOperation,
    #[error(transparent)]
    Evidence(#[from] EvidenceVerificationError),
    #[error(transparent)]
    State(#[from] CutStateError),
}

impl PreparedTransparentExecution {
    /// Up to `workers` threads prepare the blocks, each on its own anchor; with one the calling
    /// thread does. The result is the same for every count.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare<U, K, V, P>(
        rules: RuleSchedule,
        execution_epoch: u64,
        predecessor: ResolvedFinalizedState,
        queue: &RegistrationQueue,
        execution_limits: ExecutionLimits,
        anchors: &FinalizedAnchorIndex,
        artifacts: &WorkArtifacts,
        historical: &HistoricalAnchorStates<'_, U, K, V, P>,
        tenq_caches: &TenQExecutionCaches,
        workers: usize,
    ) -> Result<Self, TransparentWorkPreparationError>
    where
        U: UtxoNodeReader + Sync,
        K: KeyRegistryNodeReader + Sync,
        V: NodeReader + Sync,
        P: NodeReader + Sync,
    {
        Self::prepare_with_optional_evidence(
            rules,
            execution_epoch,
            predecessor,
            queue,
            execution_limits,
            anchors,
            artifacts,
            historical,
            tenq_caches,
            None,
            workers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_with_evidence<U, K, V, P>(
        rules: RuleSchedule,
        execution_epoch: u64,
        predecessor: ResolvedFinalizedState,
        queue: &RegistrationQueue,
        execution_limits: ExecutionLimits,
        anchors: &FinalizedAnchorIndex,
        artifacts: &WorkArtifacts,
        historical: &HistoricalAnchorStates<'_, U, K, V, P>,
        tenq_caches: &TenQExecutionCaches,
        evidence_context: EvidenceVerificationContext<'_>,
        workers: usize,
    ) -> Result<Self, TransparentWorkPreparationError>
    where
        U: UtxoNodeReader + Sync,
        K: KeyRegistryNodeReader + Sync,
        V: NodeReader + Sync,
        P: NodeReader + Sync,
    {
        let evaluation_height = predecessor
            .head()
            .height()
            .checked_add(1)
            .ok_or(TransparentWorkPreparationError::HeightOverflow)?;
        if evidence_context.rules != rules {
            return Err(TransparentWorkPreparationError::EvidenceProfile);
        }
        if evidence_context.evaluation_height != evaluation_height {
            return Err(TransparentWorkPreparationError::EvidenceHeight);
        }
        Self::prepare_with_optional_evidence(
            rules,
            execution_epoch,
            predecessor,
            queue,
            execution_limits,
            anchors,
            artifacts,
            historical,
            tenq_caches,
            Some(EvidenceAdmission::Inspect(evidence_context)),
            workers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_with_optional_evidence<U, K, V, P>(
        rules: RuleSchedule,
        execution_epoch: u64,
        predecessor: ResolvedFinalizedState,
        queue: &RegistrationQueue,
        execution_limits: ExecutionLimits,
        anchors: &FinalizedAnchorIndex,
        artifacts: &WorkArtifacts,
        historical: &HistoricalAnchorStates<'_, U, K, V, P>,
        tenq_caches: &TenQExecutionCaches,
        evidence_admission: Option<EvidenceAdmission<'_>>,
        workers: usize,
    ) -> Result<Self, TransparentWorkPreparationError>
    where
        U: UtxoNodeReader + Sync,
        K: KeyRegistryNodeReader + Sync,
        V: NodeReader + Sync,
        P: NodeReader + Sync,
    {
        let previous = predecessor.head();
        if rules.of_state(predecessor).is_none() {
            return Err(TransparentWorkPreparationError::PredecessorIdentity);
        }
        if predecessor.state().queue_root() != queue.root() {
            return Err(TransparentWorkPreparationError::QueueRootMismatch);
        }

        let height = previous
            .height()
            .checked_add(1)
            .ok_or(TransparentWorkPreparationError::HeightOverflow)?;
        let prefix = select_execution_prefix(queue.entries(), execution_limits)?;
        let execution = prefix.set()?;
        let execution_id = execution.execution_id(
            rules.chain_id(),
            rules.id_at(height).protocol_version,
            height,
            previous.cut_id(),
        );
        artifacts.require_execution(&execution)?;
        let expected_work_refs: BTreeSet<_> = execution
            .as_slice()
            .iter()
            .map(|block_id| {
                artifacts
                    .get(*block_id)
                    .ok_or(TransparentWorkPreparationError::MissingWorkArtifact)
                    .map(|artifact| artifact.header().work_ref())
            })
            .collect::<Result<_, _>>()?;
        historical.require_exact(&expected_work_refs)?;

        let queued: BTreeMap<_, _> = prefix
            .entries
            .iter()
            .map(|entry| (entry.registered().block_id(), entry.registered()))
            .collect();
        let order = execution.ordered(execution_id);
        let preparation = WorkPreparation {
            rules,
            execution_epoch,
            queued: &queued,
            first_places: first_places(&order, artifacts),
            anchors,
            artifacts,
            historical,
            tenq_caches,
            evidence_admission,
        };
        let works = in_order(order.len(), workers, |index| {
            preparation.work(index, order[index])
        })?;
        Ok(Self {
            execution_id,
            predecessor,
            height,
            execution_epoch,
            works,
        })
    }

    pub const fn execution_id(&self) -> Hash384 {
        self.execution_id
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn execution_epoch(&self) -> u64 {
        self.execution_epoch
    }

    pub fn works(&self) -> &[PreparedTransparentWork] {
        &self.works
    }

    /// Applies the prepared work before the successor cut commitment is assembled.
    pub fn execute<U, K, V, P, Q>(
        &self,
        batch: &mut CutStateBatch<'_, '_, '_, U, K, V, P, Q>,
    ) -> Result<Vec<TransparentWorkReceipt>, TransparentWorkExecutionError>
    where
        U: UtxoNodeReader,
        K: KeyRegistryNodeReader,
        V: NodeReader,
        P: NodeReader,
        Q: crate::ordered_index::OrderedIndexNodeReader,
    {
        self.execute_with_evidence(batch, None)
    }

    pub(crate) fn execute_with_evidence<U, K, V, P, Q>(
        &self,
        batch: &mut CutStateBatch<'_, '_, '_, U, K, V, P, Q>,
        evidence_context: Option<EvidenceVerificationContext<'_>>,
    ) -> Result<Vec<TransparentWorkReceipt>, TransparentWorkExecutionError>
    where
        U: UtxoNodeReader,
        K: KeyRegistryNodeReader,
        V: NodeReader,
        P: NodeReader,
        Q: crate::ordered_index::OrderedIndexNodeReader,
    {
        if batch.finalized_height() != self.height {
            return Err(TransparentWorkExecutionError::BatchHeight);
        }
        if batch.current_epoch() != self.execution_epoch {
            return Err(TransparentWorkExecutionError::BatchEpoch);
        }
        let predecessor = self.predecessor.state();
        if batch.base_utxo_root() != predecessor.utxo().root()
            || batch.base_key_registry_root() != predecessor.key_registry_root()
            || batch.base_validator_registry_root() != predecessor.validator_registry_root()
            || batch.base_stake_state_root() != predecessor.stake_state_root()
            || batch.base_pending_exit_root() != predecessor.pending_exit_root()
        {
            return Err(TransparentWorkExecutionError::BatchBaseState);
        }
        if !batch.is_pristine() {
            return Err(TransparentWorkExecutionError::BatchNotPristine);
        }

        let mut evidence = Vec::new();
        let mut ordinary = Vec::new();
        let mut receipt_slots = self
            .works
            .iter()
            .map(|work| vec![None; work.operations.len()])
            .collect::<Vec<Vec<Option<CutStateReceipt>>>>();
        for (work_index, work) in self.works.iter().enumerate() {
            for (operation_index, operation) in work.operations.iter().enumerate() {
                let entry = (work_index, operation_index);
                if operation.is_control_evidence() {
                    evidence.push((
                        operation.transaction_id(),
                        work.block_id,
                        operation_index,
                        entry,
                    ));
                } else {
                    ordinary.push(entry);
                }
            }
        }
        evidence.sort_unstable_by_key(|(transaction_id, block_id, operation_index, _)| {
            (*transaction_id, *block_id, *operation_index)
        });
        let evidence_context = if evidence.is_empty() {
            None
        } else {
            let context = evidence_context.ok_or(TransparentWorkExecutionError::EvidenceContext)?;
            if !self.accepts_evidence_context(context) {
                return Err(TransparentWorkExecutionError::EvidenceContext);
            }
            Some(context)
        };

        let mut staged = batch.clone();
        for (_, _, _, entry) in evidence {
            let registration = evidence_registration(&self.works, entry)
                .ok_or(TransparentWorkExecutionError::EvidenceOperation)?;
            if staged.evidence_candidate_ready(registration)? {
                execute_verified_evidence_at(
                    &mut staged,
                    &self.works,
                    &mut receipt_slots,
                    entry,
                    evidence_context.ok_or(TransparentWorkExecutionError::EvidenceContext)?,
                )?;
            } else {
                execute_at(&mut staged, &self.works, &mut receipt_slots, entry)?;
            }
        }
        for entry in ordinary {
            execute_at(&mut staged, &self.works, &mut receipt_slots, entry)?;
        }
        let receipts = self
            .works
            .iter()
            .zip(receipt_slots)
            .map(|(work, slots)| {
                let receipts = slots
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .expect("every prepared operation executes exactly once");
                TransparentWorkReceipt {
                    block_id: work.block_id,
                    receipts,
                }
            })
            .collect();
        *batch = staged;
        Ok(receipts)
    }

    fn accepts_evidence_context(&self, context: EvidenceVerificationContext<'_>) -> bool {
        let head = self.predecessor.head();
        context.rules.of_head(head).is_some()
            && context.rules.starts_from(context.genesis)
            && context.evaluation_height == self.height
    }
}

fn evidence_registration(
    works: &[PreparedTransparentWork],
    entry: (usize, usize),
) -> Option<&StakeRegistration> {
    let (work_index, operation_index) = entry;
    match works.get(work_index)?.operations.get(operation_index)? {
        PreparedTransparentOperation::Stake(registration) => Some(registration),
        PreparedTransparentOperation::Payment(_)
        | PreparedTransparentOperation::DuplicatePayment(_)
        | PreparedTransparentOperation::DuplicateStake(_) => None,
    }
}

fn execute_verified_evidence_at<U, K, V, P, Q>(
    batch: &mut CutStateBatch<'_, '_, '_, U, K, V, P, Q>,
    works: &[PreparedTransparentWork],
    receipts: &mut [Vec<Option<CutStateReceipt>>],
    entry: (usize, usize),
    context: EvidenceVerificationContext<'_>,
) -> Result<(), TransparentWorkExecutionError>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let (work_index, operation_index) = entry;
    let work = works
        .get(work_index)
        .ok_or(TransparentWorkExecutionError::EvidenceOperation)?;
    let registration = evidence_registration(works, entry)
        .ok_or(TransparentWorkExecutionError::EvidenceOperation)?;
    let Some(NativeOperation::Evidence { evidence }) =
        registration.transaction().body().operation()
    else {
        return Err(TransparentWorkExecutionError::EvidenceOperation);
    };
    let verified = verify_equivocation(
        context.rules,
        context.genesis,
        context.evaluation_height,
        context.resolver,
        evidence,
    )?;
    let registration = registration.with_verified_equivocation(verified)?;
    let receipt = batch.execute(CutStateOperation::Stake {
        registration: &registration,
        expected_anchor: work.anchor,
    })?;
    receipts
        .get_mut(work_index)
        .and_then(|work| work.get_mut(operation_index))
        .ok_or(TransparentWorkExecutionError::EvidenceOperation)?
        .replace(receipt);
    Ok(())
}

fn execute_at<U, K, V, P, Q>(
    batch: &mut CutStateBatch<'_, '_, '_, U, K, V, P, Q>,
    works: &[PreparedTransparentWork],
    receipts: &mut [Vec<Option<CutStateReceipt>>],
    entry: (usize, usize),
) -> Result<(), CutStateError>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: crate::ordered_index::OrderedIndexNodeReader,
{
    let (work_index, operation_index) = entry;
    let work = &works[work_index];
    let receipt = batch.execute(work.operations[operation_index].cut_operation(work.anchor))?;
    receipts[work_index][operation_index] = Some(receipt);
    Ok(())
}

/// What preparing one block reads; shared by every block of a prefix.
pub(super) struct WorkPreparation<'s, 'h, 'e, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    pub(super) rules: RuleSchedule,
    pub(super) execution_epoch: u64,
    pub(super) queued: &'s BTreeMap<Hash384, crate::RegisteredWork>,
    pub(super) first_places: BTreeMap<Hash384, (usize, usize)>,
    pub(super) anchors: &'s FinalizedAnchorIndex,
    pub(super) artifacts: &'s WorkArtifacts,
    pub(super) historical: &'s HistoricalAnchorStates<'h, U, K, V, P>,
    pub(super) tenq_caches: &'s TenQExecutionCaches,
    pub(super) evidence_admission: Option<EvidenceAdmission<'e>>,
}

impl<U, K, V, P> WorkPreparation<'_, '_, '_, U, K, V, P>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
{
    /// Rechecks the block at `index` in execution order against its anchor and authorizes its
    /// transactions. One that first appears at an earlier place is a duplicate.
    pub(super) fn work(
        &self,
        index: usize,
        block_id: Hash384,
    ) -> Result<PreparedTransparentWork, TransparentWorkPreparationError> {
        let rules = self.rules;
        let registered = self
            .queued
            .get(&block_id)
            .copied()
            .ok_or(TransparentWorkPreparationError::MissingWorkArtifact)?;
        let artifact = self
            .artifacts
            .get(block_id)
            .ok_or(TransparentWorkPreparationError::MissingWorkArtifact)?;
        let header = artifact.header();
        if header.block_id() != block_id {
            return Err(TransparentWorkPreparationError::BlockIdMismatch);
        }
        if header.work_ref() != registered.work_ref() {
            return Err(TransparentWorkPreparationError::WorkReferenceMismatch);
        }

        // Registered work keeps its admission rules across an upgrade.
        let registered_under = rules.at(registered.registration_height());
        let block_rules = registered_under.execution_rules();
        let anchor = self
            .anchors
            .resolve(header.work_ref(), registered.registration_height())?;
        let tenq_anchor = block_rules.tenq_anchor(anchor)?;
        let cache = self.tenq_caches.get(tenq_anchor)?;
        let rechecked = crate::RegisteredWork::admit(
            registered.registration_height(),
            header,
            artifact.body(),
            anchor,
            block_rules,
            cache,
        )?;
        if rechecked != registered {
            return Err(TransparentWorkPreparationError::RegistrationMismatch);
        }

        let historical = self.historical.get(anchor)?;
        let authorization = historical.authorization_context(
            rules,
            block_rules,
            registered_under.stake_admission_policy(),
            self.execution_epoch,
        )?;
        let mut operations = Vec::with_capacity(artifact.body().transactions().len());
        for (position, transaction) in artifact.body().transactions().iter().enumerate() {
            let transaction_id = transaction.transaction_id();
            let duplicate = self.first_places.get(&transaction_id) != Some(&(index, position));
            let transaction_evidence_admission = if matches!(
                transaction.body().operation(),
                Some(NativeOperation::Evidence { .. })
            ) {
                if duplicate {
                    Some(EvidenceAdmission::Deferred)
                } else {
                    self.evidence_admission
                }
            } else {
                self.evidence_admission
            };
            let operation = if duplicate {
                authorization.validate_transaction_with_evidence(
                    transaction,
                    transaction_evidence_admission,
                )?;
                if transaction.body().transaction_type() == TransactionType::Payment {
                    PreparedTransparentOperation::DuplicatePayment(transaction_id)
                } else {
                    PreparedTransparentOperation::DuplicateStake(transaction_id)
                }
            } else {
                authorization.prepare_transaction_with_evidence(
                    transaction.clone(),
                    transaction_evidence_admission,
                )?
            };
            operations.push(operation);
        }
        Ok(PreparedTransparentWork {
            block_id,
            anchor,
            operations,
        })
    }
}

/// First block and transaction indexes in prefix order, shared by block
/// preparation to detect duplicate transactions.
fn first_places(order: &[Hash384], artifacts: &WorkArtifacts) -> BTreeMap<Hash384, (usize, usize)> {
    let mut first = BTreeMap::new();
    for (index, block_id) in order.iter().enumerate() {
        let Some(artifact) = artifacts.get(*block_id) else {
            continue;
        };
        for (position, transaction) in artifact.body().transactions().iter().enumerate() {
            first
                .entry(transaction.transaction_id())
                .or_insert((index, position));
        }
    }
    first
}

/// Runs `prepare` for every index on up to `workers` threads and returns the results in index
/// order, or the error of the lowest failing index: exactly what running them one after another
/// returns. An index a thread did not run, because it failed to start or work stopped after a
/// failure, runs here.
pub(super) fn in_order<T, E>(
    count: usize,
    workers: usize,
    prepare: impl Fn(usize) -> Result<T, E> + Sync,
) -> Result<Vec<T>, E>
where
    T: Send,
    E: Send,
{
    let workers = workers.min(count);
    if workers <= 1 {
        return (0..count).map(prepare).collect();
    }
    let next = AtomicUsize::new(0);
    let first_failure = AtomicUsize::new(usize::MAX);
    let slots = (0..count).map(|_| Mutex::new(None)).collect::<Vec<_>>();
    let purpose = crate::read_purpose::read_purpose();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let worker = || {
                crate::read_purpose::set_thread_read_purpose(purpose);
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    // Indices are assigned in order, so earlier jobs are already in flight.
                    if index >= count || index > first_failure.load(Ordering::Relaxed) {
                        break;
                    }
                    let result = prepare(index);
                    if result.is_err() {
                        first_failure.fetch_min(index, Ordering::Relaxed);
                    }
                    *slots[index].lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
                }
            };
            if std::thread::Builder::new()
                .spawn_scoped(scope, worker)
                .is_err()
            {
                break;
            }
        }
    });
    slots
        .into_iter()
        .enumerate()
        .map(|(index, slot)| {
            slot.into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .unwrap_or_else(|| prepare(index))
        })
        .collect()
}
