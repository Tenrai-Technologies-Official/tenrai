use super::*;

/// A deterministic cut candidate awaiting a quorum certificate.
pub(crate) struct CutCandidateBuild {
    pub(super) predecessor: FinalizedHead,
    pub(super) produced: ProducedCut,
    pub(super) registrations: Vec<WorkRegistration>,
    pub(super) availability: AvailabilityPlan,
}

impl CutCandidateBuild {
    pub(crate) const fn candidate(&self) -> tenrai_traidag::CutCandidate {
        self.produced.candidate
    }

    pub(crate) const fn transition_proof(&self) -> &CutTransitionProof {
        &self.produced.transition_proof
    }

    pub(crate) fn registrations(&self) -> &[WorkRegistration] {
        &self.registrations
    }

    pub(crate) fn availability_receipt(&self) -> &AvailabilityReceipt {
        self.availability.receipt()
    }

    pub(crate) fn parent_precommit_receipt(&self) -> &ParentPrecommitReceipt {
        &self.produced.parent_precommit_receipt
    }

    /// The private items this cut runs, which its proposal names.
    pub(crate) fn private_items(&self) -> &tenrai_traidag::tsp2::cut_items::Tsp2CutItems {
        &self.produced.private_items
    }

    /// The proposer ran this cut to build it, so its own proposal needs no second run.
    pub(crate) fn into_prepared(
        self,
        envelope: ProposalEnvelope,
    ) -> Result<PreparedProposalCandidate, CutEngineError> {
        let mut announced = envelope.registration_ids().to_vec();
        announced.sort_unstable();
        let mut registered = self
            .registrations
            .iter()
            .map(|registration| registration.registered.block_id())
            .collect::<Vec<_>>();
        registered.sort_unstable();
        if announced != registered {
            return Err(CutEngineError::AvailabilityRegistrationMismatch);
        }
        if envelope.candidate() != self.produced.candidate
            || envelope.transition() != &self.produced.transition_proof
            || envelope.parent_precommit_receipt() != &self.produced.parent_precommit_receipt
            || envelope.availability_receipt() != self.availability.receipt()
            || envelope.private() != &self.produced.private_items
        {
            return Err(super::super::follow::FollowError::CommitmentMismatch.into());
        }
        Ok(PreparedProposalCandidate {
            predecessor: self.predecessor,
            envelope,
            produced: self.produced,
            registrations: self.registrations,
            availability: self.availability,
        })
    }
}

#[cfg(test)]
impl PreparedProposalCandidate {
    /// The certificate `seats` sign for this candidate, as their votes in a round add up to.
    pub(crate) fn certified_by_for_test(
        &self,
        engine: &CutEngine,
        seats: &[CommitteeSeat],
    ) -> Result<Certificate, CutEngineError> {
        certify(engine.chain.store(), seats, &self.produced)
    }
}

#[cfg(test)]
impl CutEngine {
    /// A receipt the seats this engine holds certify.
    pub(crate) fn seated_receipt_for_test(&self) -> Result<AvailabilityReceipt, CutEngineError> {
        self.seated_availability_receipt()
    }
}

/// A locally reconstructed proposal candidate that has not entered finality.
pub(crate) struct PreparedProposalCandidate {
    pub(super) predecessor: FinalizedHead,
    pub(super) envelope: ProposalEnvelope,
    pub(super) produced: ProducedCut,
    pub(super) registrations: Vec<WorkRegistration>,
    pub(super) availability: AvailabilityPlan,
}

impl PreparedProposalCandidate {
    pub(crate) const fn predecessor(&self) -> FinalizedHead {
        self.predecessor
    }

    /// The private items this proposal runs, with their bytes, as a vote for it keeps them.
    pub(crate) fn private_item_bytes(
        &self,
    ) -> &[(tenrai_traidag::tsp2::cut_items::Tsp2ItemId, Vec<u8>)] {
        &self.produced.private_item_bytes
    }

    /// The state nodes this proposal writes.
    pub(crate) fn written_nodes(&self) -> Arc<[StateWrite]> {
        self.produced
            .state_nodes
            .iter()
            .map(|(id, bytes)| StateWrite::new(*id, bytes.clone()))
            .collect()
    }

    /// Prepare state, availability and next-prefix data for installation of this candidate.
    pub(crate) fn install_precheck(
        &self,
        chain: ChainStore,
        state_nodes: Arc<[StateWrite]>,
        next_outputs: Vec<tenrai_traidag::OutPoint>,
        registered: Option<Vec<(WorkRegistration, super::super::follow::RawWorkPayload)>>,
        checked: Arc<std::sync::Mutex<Option<PrecheckedAvailability>>>,
    ) -> super::super::install_precheck::InstallPrecheck {
        let availability = registered.map(|registered| {
            super::super::install_precheck::AvailabilityPrecheck::new(
                self.predecessor,
                self.produced.candidate,
                self.produced.availability_queue.clone(),
                registered,
                &self.availability,
                checked,
            )
        });
        super::super::install_precheck::InstallPrecheck::new(
            chain,
            self.produced.candidate.commitment().height(),
            self.predecessor.encode().to_vec(),
            self.produced.candidate.state().encode().to_vec(),
            state_nodes,
            next_outputs,
            availability,
        )
    }

    /// The work this proposal registers, with its raw blocks.
    pub(crate) fn registered_work(
        &self,
        engine: &CutEngine,
    ) -> Result<Vec<(WorkRegistration, super::super::follow::RawWorkPayload)>, CutEngineError> {
        let candidate_id = self.produced.candidate.id();
        self.registrations
            .iter()
            .map(|entry| {
                let held = engine.raw_work_for(candidate_id, entry.registered.block_id())?;
                Ok((entry.clone(), held))
            })
            .collect()
    }

    /// The registration queue this proposal leaves behind.
    pub(crate) const fn queue(&self) -> &RegistrationQueue {
        &self.produced.queue
    }

    pub(crate) fn envelope(&self) -> &ProposalEnvelope {
        &self.envelope
    }

    pub(crate) const fn candidate(&self) -> tenrai_traidag::CutCandidate {
        self.produced.candidate
    }

    pub(crate) fn transition_proof(&self) -> &CutTransitionProof {
        &self.produced.transition_proof
    }

    /// Whether a proposal names exactly the cut that was run here; a second run gives the same.
    pub(crate) fn carries(&self, envelope: &ProposalEnvelope) -> bool {
        let held = &self.envelope;
        held.candidate() == envelope.candidate()
            && held.transition() == envelope.transition()
            && held.parent_precommit_receipt() == envelope.parent_precommit_receipt()
            && held.availability_receipt() == envelope.availability_receipt()
            && held.registration_ids() == envelope.registration_ids()
            && held.private() == envelope.private()
    }

    pub(crate) fn replace_envelope(&mut self, envelope: ProposalEnvelope) {
        self.envelope = envelope;
    }
}

/// The committee seat this node votes with.
pub struct CommitteeSeat {
    pub signer_index: u32,
    pub seed: MlDsa65KeygenSeed,
}

impl CommitteeSeat {
    /// Finds this key's canonical position in the committee for the next cut.
    pub(super) fn rebind(&mut self, committee: &ActiveCommittee) -> Result<(), CutEngineError> {
        let public_key = *self.seed.public_key().as_bytes();
        let Some(index) = committee
            .active()
            .iter()
            .position(|validator| validator.consensus_public_key == public_key)
        else {
            return Err(CutEngineError::InactiveSeat);
        };
        self.signer_index = u32::try_from(index).map_err(|_| CutEngineError::InactiveSeat)?;
        Ok(())
    }
}

/// Produces, certifies and installs cuts on top of the finalized head.
pub struct CutEngine {
    pub(super) chain: ChainStore,
    pub(super) pool: WorkPool,
    pub(super) queue: RegistrationQueue,
    pub(super) availability_queue: AvailabilityQueue,
    pub(super) mempool: Mempool,
    pub(super) transaction_status: TransactionStatusTracker,
    /// Pending eviction notices for the host.
    pub(super) displaced_transactions: Vec<Hash384>,
    pub(super) transaction_status_subscriptions: TransactionStatusSubscriptions,
    pub(super) seats: Vec<CommitteeSeat>,
    pub(super) events: broadcast::Sender<NodeEvent>,
    pub(super) anchor_states: BTreeMap<Hash384, FinalizedStateLocator>,
    pub(super) served_cut_ids: BTreeMap<u64, Hash384>,
    pub(super) served_cut_heights: HashMap<Hash384, u64>,
    pub(super) work_anchor: Option<MiningAnchor>,
    pub(in crate::chain) staged_cut: Option<CutWorkStage>,
    pub(in crate::chain) tips: super::super::tips::WorkTips,
    pub(super) settles_work: bool,
    pub(super) cut_pace: CutPace,
    pub(super) prefixes: Arc<prefix::PrefixCache>,
    pub(super) admission_contexts: super::super::transaction_admission::AdmissionContexts,
    /// Payments that passed their check, shared by the pool and block admission.
    pub(super) payment_checks: super::super::payment_checks::PaymentChecks,
    /// Loads the paths of waiting transactions before their cut prefix needs them.
    pub(super) warm_ahead: Arc<super::warm_ahead::WarmAhead>,
    pub(in crate::chain) stake_payout_cache: StakePayoutCache,
    /// Index of pooled objects peers can read without the engine lock.
    pub(super) served: Arc<super::super::served::ServedIndex>,
    /// The verified private statements and registrations, shared with build copies.
    pub(in crate::chain) private: super::super::private_stage::PrivateStage,
    /// Tests keep fewer cuts of state than the history window, to see old state go.
    #[cfg(test)]
    pub(super) state_history_cuts: Option<u64>,
    #[cfg(test)]
    pub(super) fail_after_durable_install: bool,
    #[cfg(test)]
    pub(super) fail_install_sync: bool,
}

/// Shared ownership for services that operate one local cut engine.
pub type SharedCutEngine = Arc<EngineLock<CutEngine>>;

/// A copy of the engine taken at one head, for builds that run without the engine lock.
pub(crate) struct CutBuilder {
    pub(super) engine: CutEngine,
    pub(super) head: FinalizedHead,
}

impl CutBuilder {
    /// Runs a read-only build on the copy. Its pool and queues belong to the head it was taken at,
    /// so a head that moves before or during the build turns the result into `HeadMoved`.
    pub(crate) fn build<T>(
        &self,
        build: impl FnOnce(&CutEngine) -> Result<T, CutEngineError>,
    ) -> Result<T, CutEngineError> {
        self.require_head()?;
        let built = build(&self.engine);
        self.require_head()?;
        built
    }

    pub(super) fn require_head(&self) -> Result<(), CutEngineError> {
        if self.engine.chain.finalized_head()? == self.head {
            Ok(())
        } else {
            Err(CutEngineError::HeadMoved)
        }
    }
}

#[derive(Debug, Error)]
pub enum CutEngineError {
    #[error("no committee seat is configured, so this node cannot certify a cut")]
    NoSeat,
    #[error("the next cut needs a certified availability receipt")]
    AvailabilityReceiptUnavailable,
    #[error("local availability certification is limited to the development network")]
    DevelopmentAvailabilityOnly,
    #[error("the development validator has used every view of this height")]
    DevelopmentViewsExhausted,
    #[error("the configured validator key is not active in the successor committee")]
    InactiveSeat,
    #[error("the next cut needs a certified epoch handoff")]
    HandoffRequired,
    #[error("handoff proof does not match the current activation boundary")]
    HandoffMismatch,
    #[error("the finalized state an anchor points at is not known locally")]
    UnknownAnchorState,
    #[error("the retained predecessor certificate does not match the finalized head")]
    PredecessorCertificateMismatch,
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Mempool(#[from] super::super::mempool::MempoolError),
    #[error(transparent)]
    Transaction(#[from] tenrai_traidag::TransactionError),
    #[error(transparent)]
    TransactionMass(#[from] tenrai_traidag::TransactionMassError),
    #[error(transparent)]
    WorkMass(#[from] tenrai_traidag::WorkMassError),
    #[error(transparent)]
    TransactionAdmission(#[from] TransactionAdmissionError),
    #[error(transparent)]
    RawWorkAuthorization(#[from] RawWorkAuthorizationError),
    #[error(transparent)]
    VotedWork(#[from] tenrai_traidag_storage::VotedWorkError),
    #[error(transparent)]
    Pool(#[from] WorkPoolError),
    #[error(transparent)]
    AvailabilityAnchor(#[from] tenrai_traidag::AvailabilityAnchorError),
    #[error(transparent)]
    AvailabilityTransition(#[from] AvailabilityTransitionError),
    #[error(transparent)]
    AvailabilityReceipt(#[from] tenrai_traidag::AvailabilityReceiptError),
    #[error(transparent)]
    AvailabilityCertificate(#[from] tenrai_traidag::AvailabilityCertificateError),
    #[error(transparent)]
    AvailabilityVote(#[from] tenrai_traidag::AvailabilityVoteError),
    #[error(transparent)]
    AvailabilityOutcome(#[from] tenrai_traidag::AvailabilityOutcomeError),
    #[error(transparent)]
    AvailabilityProposal(#[from] tenrai_traidag::AvailabilityProposalError),
    #[error(transparent)]
    BlockStatus(#[from] tenrai_traidag::BlockStatusError),
    #[error(transparent)]
    Produce(#[from] ProducedCutError),
    #[error(transparent)]
    Vote(#[from] tenrai_traidag::VoteError),
    #[error(transparent)]
    Certificate(#[from] tenrai_traidag::CertificateError),
    #[error(transparent)]
    Handoff(#[from] tenrai_traidag::HandoffDescriptorError),
    #[error(transparent)]
    IncomingHandoff(#[from] tenrai_traidag::IncomingHandoffError),
    #[error(transparent)]
    Verify(#[from] ConsensusCutVerifierError),
    #[error(transparent)]
    Resolver(#[from] RocksEpochSnapshotResolverError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    FinalizedAnchor(#[from] FinalizedAnchorStoreError),
    #[error(transparent)]
    Install(#[from] ValidatedCutInstallError),
    #[error(transparent)]
    FinalityRecord(#[from] RawCertifiedCutRecordError),
    #[error(transparent)]
    FinalityPersistence(#[from] CertifiedCutInstallError),
    #[error(transparent)]
    Execution(#[from] tenrai_traidag_storage::CutExecutionRecordError),
    #[error(transparent)]
    EpochState(#[from] tenrai_traidag::EpochStateError),
    #[error(transparent)]
    Pos(#[from] tenrai_traidag::PosStateError),
    #[error(transparent)]
    Priority(#[from] ProposerPriorityError),
    #[error(transparent)]
    Round(#[from] RoundError),
    #[error(transparent)]
    HistoricalAnchor(#[from] tenrai_traidag::state::HistoricalAnchorStateError),
    #[error(transparent)]
    HeadRecord(#[from] tenrai_traidag::FinalizedHeadRecordError),
    #[error(transparent)]
    InstallLimits(#[from] tenrai_traidag_storage::CertifiedCutInstallLimitsError),
    #[error(transparent)]
    Anchor(#[from] tenrai_traidag::FinalizedAnchorDerivationError),
    #[error(transparent)]
    DaaRecord(#[from] tenrai_traidag::DaaStateRecordError),
    #[error(transparent)]
    AnchorIndex(#[from] tenrai_traidag::AnchorIndexError),
    #[error(transparent)]
    ExecutionSet(#[from] tenrai_traidag::ExecutionError),
    #[error(transparent)]
    TenQCaches(#[from] tenrai_traidag::state::TenQExecutionCacheError),
    #[error(transparent)]
    StakePayout(#[from] tenrai_traidag::StakePayoutError),
    #[error(transparent)]
    ValidatorPositionIndex(#[from] tenrai_traidag::ValidatorPositionIndexError),
    #[error(transparent)]
    Settlement(#[from] tenrai_traidag::SettlementError),
    #[error(transparent)]
    Follow(#[from] super::super::follow::FollowError),
    #[error(transparent)]
    Registration(#[from] CutRegistrationRecordError),
    #[error(transparent)]
    AvailabilityRecord(#[from] tenrai_traidag_storage::CutAvailabilityRecordError),
    #[error(transparent)]
    RetainedWork(#[from] RetainedWorkError),
    #[error(transparent)]
    AvailabilityWork(#[from] tenrai_traidag_storage::AvailableWorkRecordError),
    #[error("retained work registration height differs from the committed queue")]
    RetainedRegistrationHeightMismatch,
    #[error("retained work does not reproduce the committed queue registration")]
    RetainedRegistrationMismatch,
    #[error("availability artifact {block_id} does not match the certified queue entry")]
    AvailabilityArtifactMismatch { block_id: Hash384 },
    #[error("proposal availability IDs do not reproduce the certified availability update")]
    AvailabilityAdmissionMismatch,
    #[error("availability receipt does not match the finalized predecessor")]
    AvailabilityReceiptContextMismatch,
    #[error("availability receipt does not match the verified work descriptors")]
    AvailabilityReceiptDescriptorMismatch,
    #[error("availability receipt does not reproduce the canonical availability outcome")]
    AvailabilityReceiptOutcomeMismatch,
    #[error("availability certificate does not match the cut commitment")]
    AvailabilityReceiptCertificateMismatch,
    #[error("proposal registration IDs do not reproduce the certified availability selection")]
    AvailabilityRegistrationMismatch,
    #[error("availability admission repeats finalized work block {block_id}")]
    AvailabilityWorkReplay { block_id: Hash384 },
    #[error("the finalized cut that registered queued work is not retained")]
    QueuedRegistrationCutMissing,
    #[error("execution receipts do not match their work body")]
    ExecutionReceiptMismatch,
    #[error("the head moved while the candidate was being built")]
    HeadMoved,
    #[error("the next cut's prefix waits until this cut is installed")]
    PrefixBeforeInstall,
    #[error("the finalized head changed while raw work was being authorized")]
    LiveWorkAdmissionStale,
    #[error("stake pool {interval} is not open at its scheduled closing cut")]
    StakePoolCloseState { interval: u64 },
    #[error("stake pool {interval} is missing from committed settlement state")]
    StakePoolMissing { interval: u64 },
    #[error("stake payout cursor is outside pool {interval}")]
    StakePayoutCursor { interval: u64 },
    #[error("the stake source state at finalized height {height} is unavailable locally")]
    StakeSourceUnavailable { height: u64 },
    #[error("verified finality conflict at height {height}; finality is halted")]
    FinalityConflict { height: u64 },
    #[error("finality conflict persistence did not halt finality")]
    FinalityConflictNotHalted,
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    SignerSafety(#[from] SignerSafetyStoreError),
    #[error(transparent)]
    AvailabilitySignerSafety(#[from] AvailabilitySignerSafetyStoreError),
    #[error(transparent)]
    TransactionLocation(#[from] FinalizedTransactionLocationStoreError),
    #[error(transparent)]
    SnapshotBridge(#[from] tenrai_traidag::SnapshotBridgeCertificateError),
    #[error(transparent)]
    ValidatorJournal(#[from] tenrai_traidag_storage::ValidatorJournalError),
    #[error("private transfers are not active at the next cut")]
    PrivateInactive,
    #[error("private admission is busy or its finalized snapshot changed; retry")]
    PrivateAdmissionBusy,
    #[error(transparent)]
    PrivatePool(#[from] tenrai_traidag::tsp2::private_pool::Tsp2PoolError),
    #[error("the private statement was refused: {0}")]
    PrivateStatement(String),
    #[error("this node does not hold the private rows from there")]
    PrivateHistoryUnavailable,
    #[error("the cut names private items this node does not hold yet")]
    PrivateItemsMissing,
    #[error(transparent)]
    PrivateRows(#[from] tenrai_traidag_storage::Tsp2RowError),
}
