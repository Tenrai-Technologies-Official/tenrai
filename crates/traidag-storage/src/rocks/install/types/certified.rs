use super::*;

impl CertifiedCutInstall {
    /// `rules` are those the cut was verified under, the rules of its height.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::rocks::install) fn from_verified(
        certified: &tenrai_traidag::CertifiedCut,
        rules: tenrai_traidag::RuleSetId,
        availability_receipt: AvailabilityReceipt,
        availability_limits: AvailabilityBatchLimits,
        transition_proof: CutTransitionProof,
        parent_precommit_receipt: ParentPrecommitReceipt,
        predecessor: tenrai_traidag::FinalizedHead,
        execution: CutExecutionRecord,
        daa_state: DaaControllerStateRecord,
        availability_queue: AvailabilityQueue,
        availability_artifacts: Option<AvailabilityArtifacts>,
        emission_state: EmissionStateRecord,
        emission_accounting: EmissionAccountingRecord,
        state_nodes: Vec<StateWrite>,
        state_values: Vec<StateWrite>,
        application: Vec<ApplicationRecord>,
        finalized_transactions: Vec<FinalizedTransactionRecord>,
        maximum_finalized_transaction_records: u32,
    ) -> Result<Self, CertifiedCutInstallError> {
        let availability_queue = availability_queue_write(certified, availability_queue)?;
        Ok(Self {
            record: RawCertifiedCutRecord::new(
                certified.candidate(),
                certified.certificate().clone(),
                availability_receipt,
                transition_proof,
                parent_precommit_receipt,
            )?,
            predecessor: ExpectedFinalizedHead::new(
                predecessor.chain_id(),
                predecessor.protocol_version(),
                predecessor.height(),
                predecessor.pacing_slot(),
                predecessor.cut_id(),
                predecessor.state_root(),
                predecessor.validator_set_id(),
                predecessor.params_hash(),
            )?,
            execution,
            state_commitment: certified.candidate().state().encode().to_vec(),
            daa_state,
            emission_state,
            emission_accounting,
            availability_limits,
            availability_queue,
            availability_artifacts,
            state_nodes,
            state_values,
            application,
            finalized_transactions,
            maximum_finalized_transaction_records,
            registration: None,
            retained_work: Vec::new(),
            summary: None,
            committee_members: None,
            rules,
        })
    }

    pub(crate) const fn rules(&self) -> tenrai_traidag::RuleSetId {
        self.rules
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn test_new(
        record: RawCertifiedCutRecord,
        predecessor: ExpectedFinalizedHead,
        execution: CutExecutionRecord,
        state_commitment: Vec<u8>,
        daa_state: DaaControllerStateRecord,
        emission_state: EmissionStateRecord,
        emission_accounting: EmissionAccountingRecord,
        state_nodes: Vec<StateWrite>,
        state_values: Vec<StateWrite>,
        application: Vec<ApplicationRecord>,
    ) -> Self {
        Self {
            rules: record.candidate().commitment().rules(),
            record,
            predecessor,
            execution,
            state_commitment,
            daa_state,
            emission_state,
            emission_accounting,
            availability_limits: AvailabilityBatchLimits {
                max_entries: 0,
                max_encoded_bytes: 0,
                max_logical_mass: 0,
                max_authorizations: 0,
            },
            availability_queue: None,
            availability_artifacts: None,
            state_nodes,
            state_values,
            application,
            finalized_transactions: Vec::new(),
            maximum_finalized_transaction_records: u32::MAX,
            registration: None,
            retained_work: Vec::new(),
            summary: None,
            committee_members: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_availability_artifacts(
        mut self,
        transition: AvailabilityTransition,
        record: CutAvailabilityRecord,
        work: Vec<AvailableWorkRecord>,
    ) -> Self {
        self.availability_artifacts = Some(AvailabilityArtifacts::new(transition, record, work));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_history(
        mut self,
        registration: crate::CutRegistrationRecord,
        retained_work: Vec<crate::RetainedWork>,
    ) -> Self {
        self.registration = Some(registration);
        self.retained_work = retained_work;
        self
    }

    pub fn cut_id(&self) -> Hash384 {
        self.record.cut_id()
    }

    pub(in crate::rocks::install) fn record(&self) -> &RawCertifiedCutRecord {
        &self.record
    }

    pub(in crate::rocks::install) fn predecessor(&self) -> &ExpectedFinalizedHead {
        &self.predecessor
    }

    pub(in crate::rocks::install) fn execution(&self) -> &CutExecutionRecord {
        &self.execution
    }

    pub(in crate::rocks::install) fn state_commitment(&self) -> &[u8] {
        &self.state_commitment
    }

    pub(in crate::rocks::install) const fn daa_state(&self) -> DaaControllerStateRecord {
        self.daa_state
    }

    pub(in crate::rocks::install) const fn emission_state(&self) -> EmissionStateRecord {
        self.emission_state
    }

    pub(in crate::rocks::install) const fn emission_accounting(&self) -> EmissionAccountingRecord {
        self.emission_accounting
    }

    pub(in crate::rocks::install) const fn availability_limits(&self) -> AvailabilityBatchLimits {
        self.availability_limits
    }

    pub(in crate::rocks::install) fn availability_queue(&self) -> Option<&StateWrite> {
        self.availability_queue.as_ref()
    }

    pub(in crate::rocks::install) fn availability_artifacts(
        &self,
    ) -> Option<&AvailabilityArtifacts> {
        self.availability_artifacts.as_ref()
    }

    pub(in crate::rocks::install) fn state_nodes(&self) -> &[StateWrite] {
        &self.state_nodes
    }

    pub(in crate::rocks::install) fn into_state_nodes(self) -> Vec<StateWrite> {
        self.state_nodes
    }

    pub(in crate::rocks::install) fn state_values(&self) -> &[StateWrite] {
        &self.state_values
    }

    #[must_use]
    pub(in crate::rocks::install) fn with_history(
        mut self,
        registration: Option<crate::CutRegistrationRecord>,
        retained_work: Vec<crate::RetainedWork>,
    ) -> Self {
        self.registration = registration;
        self.retained_work = retained_work;
        self
    }

    pub(in crate::rocks::install) fn registration(&self) -> Option<&crate::CutRegistrationRecord> {
        self.registration.as_ref()
    }

    pub(in crate::rocks::install) fn retained_work(&self) -> &[crate::RetainedWork] {
        &self.retained_work
    }

    pub(in crate::rocks::install) fn has_complete_history(&self) -> bool {
        let Some(registration) = self.registration() else {
            return false;
        };
        let registered = registration.registrations();
        registered.len() == self.retained_work.len()
            && registered.iter().zip(&self.retained_work).all(
                |((block_id, registration_height), work)| {
                    work.block_id() == *block_id
                        && work.registration_height() == *registration_height
                },
            )
            && (self.availability_queue.is_none() || self.availability_artifacts.is_some())
    }

    #[must_use]
    pub(in crate::rocks::install) fn with_summary(
        mut self,
        summary: Option<crate::CutSummaryRecord>,
    ) -> Self {
        self.summary = summary;
        self
    }

    pub(in crate::rocks::install) fn summary(&self) -> Option<&crate::CutSummaryRecord> {
        self.summary.as_ref()
    }

    #[must_use]
    pub(in crate::rocks::install) fn with_committee_members(
        mut self,
        members: Option<CommitteeMembers>,
    ) -> Self {
        self.committee_members = members;
        self
    }

    pub(in crate::rocks::install) fn committee_members(&self) -> Option<&CommitteeMembers> {
        self.committee_members.as_ref()
    }

    pub(in crate::rocks::install) fn application(&self) -> &[ApplicationRecord] {
        &self.application
    }

    pub(in crate::rocks::install) fn finalized_transactions(
        &self,
    ) -> &[FinalizedTransactionRecord] {
        &self.finalized_transactions
    }

    pub(in crate::rocks::install) const fn maximum_finalized_transaction_records(&self) -> u32 {
        self.maximum_finalized_transaction_records
    }
}

fn availability_queue_write(
    certified: &tenrai_traidag::CertifiedCut,
    queue: AvailabilityQueue,
) -> Result<Option<StateWrite>, CertifiedCutInstallError> {
    let root = queue.root()?;
    if root != certified.candidate().state().availability_queue_root() {
        return Err(CertifiedCutInstallError::AvailabilityQueueRootMismatch);
    }
    Ok((!queue.entries().is_empty()).then(|| StateWrite::new(root, queue.encode())))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedCutInstallOutcome {
    pub(super) cut_id: Hash384,
    pub(super) height: u64,
    pub(super) usage: CommitBudgetUsage,
}

impl CertifiedCutInstallOutcome {
    pub(in crate::rocks::install) const fn new(
        cut_id: Hash384,
        height: u64,
        usage: CommitBudgetUsage,
    ) -> Self {
        Self {
            cut_id,
            height,
            usage,
        }
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn usage(self) -> CommitBudgetUsage {
        self.usage
    }
}

#[derive(Debug, Error)]
pub enum CertifiedCutInstallError {
    #[error("certified-cut installer lock was poisoned")]
    InstallLockPoisoned,
    #[error("the checked cut belongs to another open store")]
    CheckedStoreMismatch,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    CutSummary(#[from] crate::CutSummaryError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error(transparent)]
    CommitteeMembers(#[from] CommitteeMembersStoreError),
    #[error("archive verification checkpoint cannot be advanced: {0}")]
    ArchiveCheckpoint(#[from] crate::ArchiveVerificationCheckpointStoreError),
    #[error("certified cut record is invalid: {0}")]
    RawRecord(#[from] RawCertifiedCutRecordError),
    #[error("cut execution record is invalid: {0}")]
    ExecutionRecord(#[from] CutExecutionRecordError),
    #[error("requested state commitment is malformed: {0}")]
    StateCommitment(#[from] StateCommitmentError),
    #[error("requested state commitment differs from the certified cut")]
    StateCommitmentMismatch,
    #[error("the cut commits private state under rules without private transfers")]
    PrivateStateOutsideRules,
    #[error("DAA controller state is invalid: {0}")]
    DaaState(#[from] DaaStateRecordError),
    #[error("DAA controller state does not match the committed DAA root")]
    DaaStateRootMismatch,
    #[error("emission state is invalid: {0}")]
    EmissionState(#[from] EmissionStateRecordError),
    #[error("emission state does not match the committed emission root")]
    EmissionStateRootMismatch,
    #[error("emission-accounting record does not match the committed accounting root")]
    EmissionAccountingRootMismatch,
    #[error("availability queue does not match the committed availability root")]
    AvailabilityQueueRootMismatch,
    #[error("a registration or nonempty availability queue has no durable availability artifacts")]
    AvailabilityArtifactsRequired,
    #[error("availability artifacts require the cut registration record")]
    AvailabilityRegistrationRequired,
    #[error("availability selected work does not match the cut registration set")]
    AvailabilityRegistrationMismatch,
    #[error("availability artifacts require complete retained registration history")]
    AvailabilityHistoryIncomplete,
    #[error("availability replay history record is invalid")]
    AvailabilityHistoryRecord,
    #[error("availability queue is invalid: {0}")]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error("requested predecessor head is malformed: {0}")]
    Predecessor(#[from] FinalizedHeadRecordError),
    #[error("certified cut does not directly follow its requested predecessor")]
    PredecessorMismatch,
    #[error("certified cut does not match this store's chain identity")]
    WrongChainId,
    #[error("certified cut does not match this store's parameter identity")]
    WrongParameters,
    #[error("too many state-node records in one certified cut")]
    StateNodeLimit,
    #[error("too many state-value records in one certified cut")]
    StateValueLimit,
    #[error("too many application records in one certified cut")]
    ApplicationLimit,
    #[error("state-node records are not in strictly increasing key order")]
    StateNodeOrder,
    #[error("state-value records are not in strictly increasing key order")]
    StateValueOrder,
    #[error("state-node record is empty or exceeds its configured byte limit")]
    StateNodeBytes,
    #[error("state-value record is empty or exceeds its configured byte limit")]
    StateValueBytes,
    #[error("emission-accounting record exceeds the configured state-value byte limit")]
    EmissionAccountingBytes,
    #[error("a generic state-value record uses the reserved emission-accounting key")]
    EmissionAccountingStateValueCollision,
    #[error("a generic state-value record uses the reserved availability-queue key")]
    AvailabilityQueueStateValueCollision,
    #[error("application record has an empty or oversized key")]
    ApplicationKeyBytes,
    #[error("application record has an empty or oversized value")]
    ApplicationValueBytes,
    #[error("application records are not in strictly increasing column/key order")]
    ApplicationOrder,
    #[error("transaction-location records must use the dedicated finalized-status index")]
    TransactionLocationApplicationReserved,
    #[error("application writes cannot replace the local work-execution index")]
    WorkExecutionApplicationReserved,
    #[error("application writes cannot replace the private nullifier-key index or its readiness")]
    Tsp2NullifierKeyApplicationReserved,
    #[error("generic application writes may not change the local bootstrap retention gate")]
    RetentionProviderApplicationReserved,
    #[error(transparent)]
    TransactionLocationRecord(#[from] FinalizedTransactionRecordError),
    #[error("too many finalized transaction locations in one certified cut")]
    TransactionLocationLimit,
    #[error("finalized transaction locations are not in strictly increasing transaction-ID order")]
    TransactionLocationOrder,
    #[error("a finalized transaction location does not match the certified cut")]
    TransactionLocationFinality,
    #[error("a finalized transaction location refers to work outside the certified execution set")]
    TransactionLocationWork,
    #[error("a finalized transaction location primary key does not match its stored record")]
    TransactionLocationPrimaryKey,
    #[error("a finalized transaction location conflicts with durable terminal status")]
    TransactionLocationConflict,
    #[error("a finalized transaction location height index conflicts with durable data")]
    TransactionLocationIndexConflict,
    #[error("a finalized transaction location primary record has no matching height index")]
    TransactionLocationIndexMissing,
    #[error("a finalized transaction location height index is malformed")]
    TransactionLocationIndexMalformed,
    #[error("a finalized transaction location does not have a matching durable finality record")]
    TransactionLocationFinalityMissing,
    #[error("certified-cut batch exceeds its local commit budget: {0}")]
    Budget(#[from] CommitBudgetError),
    #[error("stored finalized head is malformed")]
    StoredHeadMalformed,
    #[error("the durable genesis head must be initialized before installing network cuts")]
    GenesisHeadRequired,
    #[error("stored finalized head does not match the transition predecessor")]
    HeadMismatch,
    #[error("certified cut is older than the durable finalized head")]
    StaleCut,
    #[error("this certified cut is already durably installed")]
    Replay,
    #[error("a replayed certified cut does not match the durable state")]
    ReplayConflict,
    #[error("a cut record already exists at this cut identifier")]
    CutKeyConflict,
    #[error("a verified-finality marker already exists at this cut identifier")]
    VerifiedFinalityConflict,
    #[error("a different cut already occupies this finalized height")]
    HeightConflict,
    #[error("finality is durably halted after conflicting certified cuts")]
    FinalityHalted,
    #[error("stored finality halt marker is malformed")]
    FinalityHaltMarkerMalformed,
    #[error("a state commitment already exists for this cut")]
    StateCommitmentConflict,
    #[error("an execution record already exists for this cut")]
    ExecutionRecordConflict,
    #[error("state-node content conflicts with its existing address")]
    StateNodeConflict,
    #[error("state-value content conflicts with its existing address")]
    StateValueConflict,
    #[error("availability-queue content conflicts with its existing address")]
    AvailabilityQueueConflict,
    #[error("an availability record already exists for this finalized cut")]
    AvailabilityRecordConflict,
    #[error("available work content conflicts with its existing block identifier")]
    AvailableWorkConflict,
    #[error("terminal availability work is absent before its raw artifact is removed")]
    TerminalAvailableWorkMissing,
    #[error("DAA state content conflicts with its existing commitment")]
    DaaStateConflict,
    #[error("emission state content conflicts with its existing commitment")]
    EmissionStateConflict,
    #[error("emission-accounting content conflicts with its existing commitment")]
    EmissionAccountingConflict,
    #[error("committee membership content conflicts with its existing root")]
    CommitteeMembersConflict,
    #[error("an append-only application record already exists")]
    ApplicationRecordConflict,
    #[error("stored certified-cut data does not match the durable head")]
    StoredCutRecordConflict,
    #[error("the durable finalized head has no verified-finality marker")]
    VerifiedFinalityMissing,
    #[error("the durable verified-finality marker is malformed")]
    VerifiedFinalityMalformed,
    #[error("the durable verified-finality marker does not match the finalized head")]
    VerifiedFinalityMismatch,
    #[error("a finality conflict cannot target the genesis anchor")]
    FinalityConflictGenesis,
    #[error(
        "the historical finalized state needed to verify a finality conflict is unavailable: {0}"
    )]
    FinalityConflictState(#[from] FinalizedStateStoreError),
    #[error("the historical cut needed to verify a finality conflict is unavailable: {0}")]
    FinalityConflictHistory(#[from] HistoryError),
    #[error("the epoch snapshot needed to verify a finality conflict is unavailable: {0}")]
    FinalityConflictSnapshot(#[from] RocksEpochSnapshotResolverError),
    #[error(
        "the conflicting certified cut does not verify against its historical predecessor: {0}"
    )]
    FinalityConflictCertificate(#[from] ConsensusCutVerifierError),
    #[error("the conflicting certified cut is ahead of durable finality")]
    FinalityConflictFuture { height: u64, head_height: u64 },
    #[error("no durable certified cut exists at the conflicting height")]
    FinalityConflictHeightMissing { height: u64 },
    #[error("the conflicting certified cut is already the durable finalized cut")]
    FinalityConflictSameCut,
    #[error("finality conflict at height {height}; safety evidence was stored")]
    FinalityConflict { height: u64 },
    #[error("safety-evidence record conflicts with durable evidence")]
    SafetyEvidenceConflict,
    #[error("finality-conflict evidence exceeds its local commit budget: {0}")]
    SafetyEvidenceBudget(CommitBudgetError),
    #[error("finality-conflict evidence is too large to encode")]
    SafetyEvidenceTooLarge,
}
