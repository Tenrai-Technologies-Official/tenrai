use super::types::AvailabilityArtifacts;
use super::{
    ApplicationRecord, CertifiedCutInstall, CertifiedCutInstallError, CertifiedCutInstallLimits,
    CertifiedCutInstallOutcome, StateWrite,
};
use crate::{
    AvailableWorkRecord, AvailableWorkRecordError, CommitteeMembersStoreError,
    CutAvailabilityRecord, CutAvailabilityRecordError, FinalizedStateLocator,
    FinalizedStateStoreError, FinalizedStateView, FinalizedTransactionRecord, RetainedWork,
    RetainedWorkError, RocksEpochSnapshotResolver, RocksEpochSnapshotResolverError, StoreError,
    TraiDagStore,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;
use tenrai_traidag::pos::CutTransitionProof;
use tenrai_traidag::{
    AvailabilityQueue, AvailabilityQueueEntry, AvailabilityQueueError, AvailabilityReceipt,
    AvailabilityTransition, AvailabilityTransitionError, BlockStatus, BlockStatusError,
    CertifiedCut, CommitteeMembers, ConsensusCutVerifier, ConsensusCutVerifierError, CutCandidate,
    EmissionAccountingRecord, EmissionAccountingRecordError, EmissionTransitionError, EpochState,
    EpochStateError, GenesisDescriptor, ParentPrecommitReceipt, PreparedEmissionTransition,
    RuleSchedule,
    patricia::{MapError, NodeReader},
};
use thiserror::Error;

use super::super::schema;
use super::super::state_release::StateReleasePlan;

mod availability;
use availability::*;

/// A validated cut whose install checks passed on the head it extends; only that head may
/// write it.
pub struct CheckedCutInstall {
    install: CertifiedCutInstall,
    limits: CertifiedCutInstallLimits,
    release: StateReleasePlan,
}

impl CheckedCutInstall {
    /// The state nodes this install writes, so the prefix of the cut after it can run on them
    /// before they are written.
    pub fn state_nodes(&self) -> &[StateWrite] {
        self.install.state_nodes()
    }
}

/// Opaque consensus output accepted by the durable finalized-cut installer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedCutInstall {
    certified: CertifiedCut,
    availability_receipt: AvailabilityReceipt,
    transition_proof: CutTransitionProof,
    parent_precommit_receipt: ParentPrecommitReceipt,
    emission: PreparedEmissionTransition,
    emission_accounting: EmissionAccountingRecord,
    execution: crate::CutExecutionRecord,
    daa_state: tenrai_traidag::DaaControllerStateRecord,
    availability_queue: AvailabilityQueue,
    availability_artifacts: Option<AvailabilityArtifacts>,
    state_nodes: Vec<StateWrite>,
    state_values: Vec<StateWrite>,
    application: Vec<ApplicationRecord>,
    finalized_transactions: Vec<FinalizedTransactionRecord>,
    committee_members: Option<CommitteeMembers>,
    registration: Option<crate::CutRegistrationRecord>,
    retained_work: Vec<crate::RetainedWork>,
    summary: Option<crate::CutSummaryRecord>,
    /// The head and candidate the store checked the availability records against ahead.
    availability_prechecked: Option<(tenrai_traidag::FinalizedHead, CutCandidate)>,
}

/// The availability records the install of a cut writes: its registration record, the work it
/// retains, and, when the cut changes availability, the transition with its record and the work
/// it admits.
#[derive(Clone, Debug)]
pub struct CutAvailabilityParts {
    registration: crate::CutRegistrationRecord,
    retained_work: Vec<RetainedWork>,
    artifacts: Option<AvailabilityArtifacts>,
}

impl CutAvailabilityParts {
    pub fn new(
        registration: crate::CutRegistrationRecord,
        retained_work: Vec<RetainedWork>,
        artifacts: Option<(
            AvailabilityTransition,
            CutAvailabilityRecord,
            Vec<AvailableWorkRecord>,
        )>,
    ) -> Self {
        Self {
            registration,
            retained_work,
            artifacts: artifacts.map(|(transition, record, work)| {
                AvailabilityArtifacts::new(transition, record, work)
            }),
        }
    }
}

/// The availability records of one candidate that the store checked against one head while
/// the votes on the candidate were collected. Only the store makes one and nothing changes it,
/// so the install of exactly that candidate on exactly that head takes its records as they are;
/// any other install checks the records it brings itself.
#[derive(Debug)]
pub struct PrecheckedAvailability {
    head: tenrai_traidag::FinalizedHead,
    candidate: CutCandidate,
    parts: CutAvailabilityParts,
}

impl PrecheckedAvailability {
    pub const fn candidate(&self) -> CutCandidate {
        self.candidate
    }
}

#[derive(Debug, Error)]
pub enum ValidatedCutInstallError {
    #[error("the certified cut does not match its emission transition: {0}")]
    Emission(#[from] EmissionTransitionError),
    #[error("the durable finalized predecessor is unavailable or invalid: {0}")]
    Predecessor(#[from] FinalizedStateStoreError),
    #[error("the durable genesis state could not resolve its epoch snapshot: {0}")]
    SnapshotResolver(#[from] RocksEpochSnapshotResolverError),
    #[error("the certificate does not verify against the durable predecessor: {0}")]
    Certificate(#[from] ConsensusCutVerifierError),
    #[error("the parent precommit receipt does not bind the certified candidate")]
    ParentPrecommitReceiptBinding,
    #[error("the supplied emission transition differs from the durable predecessor")]
    TransitionContext,
    #[error("the emission-accounting record is invalid for the active profile: {0}")]
    EmissionAccounting(#[from] EmissionAccountingRecordError),
    #[error("the emission-accounting record does not match the certified candidate state")]
    EmissionAccountingRoot,
    #[error("the emission-accounting record does not cover the certified candidate height")]
    EmissionAccountingHeight,
    #[error("the availability queue does not match the certified candidate state")]
    AvailabilityQueueRoot,
    #[error("the availability queue is invalid: {0}")]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error("a nonempty registration or availability transition requires durable artifacts")]
    AvailabilityArtifactsRequired,
    #[error("a fully empty availability transition must not retain artifacts")]
    AvailabilityArtifactsUnexpected,
    #[error("availability transition does not match the durable predecessor: {0}")]
    AvailabilityTransition(#[from] AvailabilityTransitionError),
    #[error("availability record is invalid: {0}")]
    AvailabilityRecord(#[from] CutAvailabilityRecordError),
    #[error("availability work artifact is invalid: {0}")]
    AvailabilityWork(AvailableWorkRecordError),
    #[error("availability artifacts require the cut registration record")]
    AvailabilityRegistrationRequired,
    #[error("availability transition has another post queue")]
    AvailabilityPostQueue,
    #[error("availability work artifacts are not in strictly increasing block-ID order")]
    AvailabilityWorkOrder,
    #[error("availability work artifacts do not match the admitted availability set")]
    AvailabilityWorkSet,
    #[error("availability work artifact does not match its admitted queue entry")]
    AvailabilityWorkEntry,
    #[error("availability admission repeats a block already registered in predecessor state")]
    AvailabilityWorkReplay,
    #[error("predecessor block-status state is invalid: {0}")]
    AvailabilityBlockStatus(#[from] BlockStatusError),
    #[error("a referenced availability work artifact is absent or does not match its queue entry")]
    AvailabilityCarryMissing,
    #[error("retained work does not cover the selected availability set")]
    AvailabilityRetainedWorkSet,
    #[error("retained availability work is invalid: {0}")]
    AvailabilityRetainedWork(#[from] RetainedWorkError),
    #[error("retained availability work differs from its raw availability artifact")]
    AvailabilityRetainedWorkMismatch,
    #[error("availability artifact storage failed: {0}")]
    AvailabilityStorage(#[from] StoreError),
    #[error("availability artifact read failed: {0}")]
    AvailabilityRocks(#[from] rocksdb::Error),
    #[error("the validated cut could not be persisted: {0}")]
    Persistence(#[from] CertifiedCutInstallError),
    #[error("the candidate epoch state is invalid: {0}")]
    EpochState(#[from] EpochStateError),
    #[error("the candidate epoch state has no snapshot for its own epoch")]
    CandidateSnapshotMissing,
    #[error("the supplied committee membership does not match the candidate epoch snapshot")]
    CommitteeMembersRoot,
    #[error("the candidate epoch state refers to committee membership that is not available")]
    CommitteeMembersMissing,
    #[error(transparent)]
    CommitteeMembers(#[from] CommitteeMembersStoreError),
    #[error(transparent)]
    Registration(#[from] crate::CutRegistrationRecordError),
    #[error(transparent)]
    HeadRecord(#[from] tenrai_traidag::FinalizedHeadRecordError),
}

impl ValidatedCutInstall {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        certified: CertifiedCut,
        availability_receipt: AvailabilityReceipt,
        transition_proof: CutTransitionProof,
        parent_precommit_receipt: ParentPrecommitReceipt,
        emission: PreparedEmissionTransition,
        emission_accounting: EmissionAccountingRecord,
        execution: crate::CutExecutionRecord,
        daa_state: tenrai_traidag::DaaControllerStateRecord,
        availability_queue: AvailabilityQueue,
        state_nodes: Vec<StateWrite>,
        state_values: Vec<StateWrite>,
        application: Vec<ApplicationRecord>,
    ) -> Result<Self, ValidatedCutInstallError> {
        emission.require_candidate(certified.candidate())?;
        if certified
            .candidate()
            .commitment()
            .parent_precommit_receipt_id()
            != parent_precommit_receipt.id()
        {
            return Err(ValidatedCutInstallError::ParentPrecommitReceiptBinding);
        }
        if emission_accounting.commitment()
            != certified.candidate().state().emission_accounting_root()
        {
            return Err(ValidatedCutInstallError::EmissionAccountingRoot);
        }
        validate_availability_queue(certified.candidate(), &availability_queue)?;
        Ok(Self {
            certified,
            availability_receipt,
            transition_proof,
            parent_precommit_receipt,
            emission,
            emission_accounting,
            execution,
            daa_state,
            availability_queue,
            availability_artifacts: None,
            state_nodes,
            state_values,
            application,
            finalized_transactions: Vec::new(),
            committee_members: None,
            registration: None,
            retained_work: Vec::new(),
            summary: None,
            availability_prechecked: None,
        })
    }

    /// Stores local observations alongside the cut for diagnostics.
    #[must_use]
    pub fn with_cut_summary(mut self, summary: crate::CutSummaryRecord) -> Self {
        self.summary = Some(summary);
        self
    }

    #[must_use]
    pub fn with_committee_members(mut self, members: CommitteeMembers) -> Self {
        self.committee_members = Some(members);
        self
    }

    /// Derives terminal transaction results from the deterministic execution receipts.
    #[must_use]
    pub fn with_finalized_transaction_receipts(
        mut self,
        receipts: &[tenrai_traidag::TransparentWorkReceipt],
    ) -> Self {
        self.finalized_transactions =
            FinalizedTransactionRecord::from_execution_receipts(self.certified.head(), receipts);
        self
    }

    /// Supplies pre-derived terminal records for a verified cut.
    #[must_use]
    pub fn with_finalized_transaction_records(
        mut self,
        records: Vec<FinalizedTransactionRecord>,
    ) -> Self {
        self.finalized_transactions = records;
        self
    }

    /// Adds the history a peer needs to replay this cut, in the same write.
    #[must_use]
    pub fn with_history(
        mut self,
        registration: crate::CutRegistrationRecord,
        retained_work: Vec<crate::RetainedWork>,
    ) -> Self {
        self.registration = Some(registration);
        self.retained_work = retained_work;
        self.availability_prechecked = None;
        self
    }

    /// Adds the registration record, the retained work and the availability artifacts.
    #[must_use]
    pub fn with_availability_parts(self, parts: CutAvailabilityParts) -> Self {
        let mut install = self.with_history(parts.registration, parts.retained_work);
        install.availability_artifacts = parts.artifacts;
        install
    }

    /// Adds availability records the store checked ahead. The install skips their checks only
    /// on the head and for the candidate they were checked for.
    #[must_use]
    pub fn with_prechecked_availability(self, prechecked: PrecheckedAvailability) -> Self {
        let mut install = self.with_availability_parts(prechecked.parts);
        install.availability_prechecked = Some((prechecked.head, prechecked.candidate));
        install
    }

    /// Adds the raw work and transition record needed to restore availability.
    #[must_use]
    pub fn with_availability_artifacts(
        mut self,
        transition: AvailabilityTransition,
        record: CutAvailabilityRecord,
        work: Vec<AvailableWorkRecord>,
    ) -> Self {
        self.availability_artifacts = Some(AvailabilityArtifacts::new(transition, record, work));
        self.availability_prechecked = None;
        self
    }

    pub fn certified(&self) -> &CertifiedCut {
        &self.certified
    }

    pub fn availability_receipt(&self) -> &AvailabilityReceipt {
        &self.availability_receipt
    }

    pub(crate) fn transition_proof(&self) -> &CutTransitionProof {
        &self.transition_proof
    }

    pub fn parent_precommit_receipt(&self) -> &ParentPrecommitReceipt {
        &self.parent_precommit_receipt
    }

    pub const fn emission(&self) -> PreparedEmissionTransition {
        self.emission
    }

    pub const fn emission_accounting(&self) -> EmissionAccountingRecord {
        self.emission_accounting
    }

    pub fn execution(&self) -> &crate::CutExecutionRecord {
        &self.execution
    }

    pub const fn daa_state(&self) -> tenrai_traidag::DaaControllerStateRecord {
        self.daa_state
    }

    fn availability_queue(&self) -> &AvailabilityQueue {
        &self.availability_queue
    }

    fn availability_artifacts(&self) -> Option<&AvailabilityArtifacts> {
        self.availability_artifacts.as_ref()
    }
}

fn validate_availability_queue(
    candidate: CutCandidate,
    queue: &AvailabilityQueue,
) -> Result<(), ValidatedCutInstallError> {
    if queue.root()? != candidate.state().availability_queue_root() {
        return Err(ValidatedCutInstallError::AvailabilityQueueRoot);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_availability_artifacts(
    store: &TraiDagStore,
    rules: RuleSchedule,
    candidate: CutCandidate,
    predecessor: &FinalizedStateView<'_>,
    predecessor_queue: &AvailabilityQueue,
    post_queue: &AvailabilityQueue,
    registration: Option<&crate::CutRegistrationRecord>,
    retained_work: &[RetainedWork],
    artifacts: Option<&AvailabilityArtifacts>,
) -> Result<(), ValidatedCutInstallError> {
    let transition_nontrivial = artifacts.is_some_and(|artifacts| {
        !artifacts.transition().admitted().is_empty()
            || !artifacts.transition().selected().is_empty()
            || !artifacts.transition().retired_block_ids().is_empty()
    });
    let nontrivial = registration.is_some_and(|record| !record.entries().is_empty())
        || !predecessor_queue.entries().is_empty()
        || !post_queue.entries().is_empty()
        || transition_nontrivial;
    let Some(artifacts) = artifacts else {
        return if nontrivial {
            Err(ValidatedCutInstallError::AvailabilityArtifactsRequired)
        } else {
            Ok(())
        };
    };
    if !nontrivial {
        return Err(ValidatedCutInstallError::AvailabilityArtifactsUnexpected);
    }

    let transition = artifacts.transition();
    transition.verify_predecessor_queue(predecessor_queue)?;
    if transition.post_queue() != post_queue {
        return Err(ValidatedCutInstallError::AvailabilityPostQueue);
    }
    let registration =
        registration.ok_or(ValidatedCutInstallError::AvailabilityRegistrationRequired)?;
    let finalized = tenrai_traidag::FinalizedHead::decode_record(
        &tenrai_traidag::FinalizedHead::from_candidate(candidate).encode(),
    )?;
    artifacts.record().require_transition(
        finalized,
        candidate,
        predecessor_queue.root()?,
        transition,
        registration,
        crate::CutAvailabilityRecordLimits::from_profile(
            rules.at(candidate.commitment().height()),
        )?,
    )?;
    let admitted = validate_admitted_availability_work(rules, artifacts)?;
    reject_registered_availability_work(predecessor, artifacts)?;
    let mut available =
        require_referenced_available_work(store, rules, predecessor_queue, post_queue, &admitted)?;
    // A cut may register work it admits; that record is in this install, not yet in the store.
    for work in artifacts.work() {
        available
            .entry(work.block_id())
            .or_insert_with(|| work.clone());
    }
    validate_selected_retained_work(rules, registration, &available, retained_work)?;
    Ok(())
}

fn reject_registered_availability_work(
    predecessor: &FinalizedStateView<'_>,
    artifacts: &AvailabilityArtifacts,
) -> Result<(), ValidatedCutInstallError> {
    let status = BlockStatus::from_root(predecessor.state().block_status_root());
    let nodes = predecessor.state_nodes();
    for block_id in artifacts.record().admitted_block_ids() {
        if status.record(&nodes, *block_id)?.is_some() {
            return Err(ValidatedCutInstallError::AvailabilityWorkReplay);
        }
    }
    Ok(())
}

fn validate_admitted_availability_work(
    rules: RuleSchedule,
    artifacts: &AvailabilityArtifacts,
) -> Result<BTreeMap<Hash384, AvailabilityQueueEntry>, ValidatedCutInstallError> {
    let work = artifacts.work();
    if work
        .windows(2)
        .any(|pair| pair[0].block_id() >= pair[1].block_id())
    {
        return Err(ValidatedCutInstallError::AvailabilityWorkOrder);
    }
    if work.len() != artifacts.record().admitted_block_ids().len()
        || work.iter().map(AvailableWorkRecord::block_id).ne(artifacts
            .record()
            .admitted_block_ids()
            .iter()
            .copied())
    {
        return Err(ValidatedCutInstallError::AvailabilityWorkSet);
    }

    let admitted = artifacts
        .transition()
        .admitted()
        .iter()
        .map(|entry| (entry.descriptor().block_id(), *entry))
        .collect::<BTreeMap<_, _>>();
    if admitted.len() != work.len() {
        return Err(ValidatedCutInstallError::AvailabilityWorkSet);
    }
    for record in work {
        let block_id = record.block_id();
        let decoded = AvailableWorkRecord::decode_for_block(block_id, &record.encode(), rules)
            .map_err(ValidatedCutInstallError::AvailabilityWork)?;
        if admitted.get(&block_id) != Some(&decoded.entry()) {
            return Err(ValidatedCutInstallError::AvailabilityWorkEntry);
        }
    }
    Ok(admitted)
}
