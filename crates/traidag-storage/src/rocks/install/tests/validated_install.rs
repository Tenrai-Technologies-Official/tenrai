use super::*;
use crate::certified_record::test_availability_receipt;
use crate::rocks::install::CertifiedCutInstallError;
use crate::{
    AvailableWorkRecord, CommitBudgetError, CutAvailabilityParts, CutAvailabilityRecord,
    CutAvailabilityRecordLimits, CutRegistrationRecord, CutReward, CutSummaryRecord,
    FinalizedStateRecordError, MAX_CUT_REGISTRATION_ENTRIES,
};
use rocksdb::WriteBatch;
use tenrai_primitives::SpendLock;
use tenrai_traidag::no_transition_id;
use tenrai_traidag::pos::CutTransitionProof;
use tenrai_traidag::{
    ActiveCommittee, AvailabilityAnchor, AvailabilityAnchors, AvailabilityQueue,
    AvailabilityQueueEntry, AvailabilitySelectionContext, AvailabilityTransition,
    DaaControllerState, ParentPrecommitReceipt, ParentSet, QueueLimits, WorkBody, WorkHeader,
};

#[path = "validated_install/accounting.rs"]
mod accounting;
#[path = "validated_install/execution.rs"]
mod execution;
use accounting::*;
#[path = "validated_install/records.rs"]
mod records;

/// The registration root of a cut that registered nothing.
pub(super) fn empty_registration_root(
    profile: ConsensusProfile,
    previous_cut_id: Hash384,
) -> Hash384 {
    tenrai_traidag::RegistrationBatch::build(
        1,
        previous_cut_id,
        Vec::new(),
        profile.admission().registration_limits(),
    )
    .expect("an empty batch builds")
    .root()
    .expect("an empty batch has a root")
}

pub(super) fn validated_install_limits() -> CertifiedCutInstallLimits {
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(64, 1_000_000),
        CommitFootprint::new(8, 8_192),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(16, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    CertifiedCutInstallLimits::new(budget, records, MAX_CUT_EXECUTION_WORK_IDS).unwrap()
}

pub(super) fn validated_height_one_request(
    store: &TraiDagStore,
    profile: ConsensusProfile,
    bundle: &GenesisStateBundle,
) -> ValidatedCutInstall {
    validated_height_one_request_with_execution(store, profile, bundle, Vec::new())
}

pub(super) fn validated_height_one_request_with_execution(
    store: &TraiDagStore,
    profile: ConsensusProfile,
    bundle: &GenesisStateBundle,
    execution_work_ids: Vec<Hash384>,
) -> ValidatedCutInstall {
    validated_height_one_request_with_availability_queue(
        store,
        profile,
        bundle,
        execution_work_ids,
        AvailabilityQueue::default(),
    )
    .unwrap()
}

fn validated_height_one_request_with_availability_queue(
    store: &TraiDagStore,
    profile: ConsensusProfile,
    bundle: &GenesisStateBundle,
    execution_work_ids: Vec<Hash384>,
    availability_queue: AvailabilityQueue,
) -> Result<ValidatedCutInstall, ValidatedCutInstallError> {
    let genesis = bundle.descriptor();
    let (predecessor, previous_emission, mut accounting) = {
        let current = store.finalized_state(genesis, profile.into()).unwrap();
        (
            current.resolved(),
            current.emission_record().unwrap(),
            current.emission_accounting().unwrap(),
        )
    };

    let (next_emission, _) = previous_emission
        .state(profile.emission())
        .unwrap()
        .transition()
        .unwrap();
    let successor_emission = next_emission.record();
    accounting
        .apply_schedule_successor(
            &previous_emission.state(profile.emission()).unwrap(),
            successor_emission,
        )
        .unwrap();
    let successor_accounting = accounting.record();
    let (next_daa, _) = bundle
        .daa_state()
        .state()
        .unwrap()
        .apply_finalized_cut(FinalizedDaaCut::new(
            1,
            profile.controller_segment_id(),
            profile.admission().profile_id(),
            RegistrationBatchUsage {
                blocks: 0,
                encoded_bytes: 0,
                logical_mass: 0,
                authorizations: 0,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            &[],
        ))
        .unwrap();
    let daa_state = DaaControllerStateRecord::from_state(next_daa);
    let previous_state = predecessor.state();
    let next_state = StateCommitment::new(
        previous_state.protocol_version(),
        1,
        previous_state.utxo(),
        previous_state.queue_root(),
        availability_queue.root().unwrap(),
        previous_state.block_status_root(),
        previous_state.validator_registry_root(),
        previous_state.key_registry_root(),
        previous_state.stake_state_root(),
        previous_state.pending_exit_root(),
        previous_state.proposer_priority_root(),
        previous_state.epoch_state_root(),
        successor_emission.commitment(),
        successor_accounting.commitment(),
        daa_state.commitment(),
        previous_state.settlement_root(),
        previous_state.compute_root(),
        previous_state.params_hash(),
    );
    let rules = profile.execution_rules();
    let execution_set = ExecutionSet::new(execution_work_ids.clone()).unwrap();
    let availability_receipt = test_availability_receipt(
        rules.chain_id(),
        rules.protocol_version(),
        profile.params_hash(),
        predecessor.head().height(),
        predecessor.head().cut_id(),
        bundle.epoch_snapshot().committee().validator_set_id(),
        1,
    );
    let parent_precommit_receipt = ParentPrecommitReceipt::not_sampled();
    let candidate = CutCandidate::new(
        CutCommitment::new(
            rules.chain_id(),
            rules.protocol_version(),
            1,
            predecessor.head().pacing_slot() + 1,
            predecessor.head().cut_id(),
            execution_set.execution_id(
                rules.chain_id(),
                rules.protocol_version(),
                1,
                predecessor.head().cut_id(),
            ),
            empty_registration_root(profile, predecessor.head().cut_id()),
            next_state.root(),
            bundle.epoch_snapshot().committee().validator_set_id(),
            profile.params_hash(),
            no_transition_id(),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            parent_precommit_receipt.id(),
        ),
        next_state,
    )
    .unwrap();
    let signer = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let vote = Vote::sign(
        VoteBody::new(
            rules.chain_id(),
            rules.protocol_version(),
            candidate.commitment().validator_set_id(),
            1,
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        &signer,
        [72; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let resolver = RocksEpochSnapshotResolver::new(
        store,
        profile.into(),
        genesis,
        bundle.resolved_state(profile).unwrap(),
    )
    .unwrap();
    let certified = ConsensusCutVerifier::new(profile.into(), genesis)
        .unwrap()
        .verify(
            candidate,
            Certificate::from_votes(vec![vote]).unwrap(),
            &CutTransitionProof::ordinary(),
            predecessor,
            &resolver,
        )
        .unwrap();
    let emission = PreparedEmissionTransition::prepare(
        profile.into(),
        predecessor,
        previous_emission,
        certified.candidate(),
        successor_emission,
    )
    .unwrap();
    let finalized = FinalizedHead::decode_record(&certified.head().encode()).unwrap();
    let execution = CutExecutionRecord::from_finalized_cut(
        finalized,
        certified.candidate().commitment(),
        execution_work_ids,
        MAX_CUT_EXECUTION_WORK_IDS,
    )
    .unwrap();
    ValidatedCutInstall::new(
        certified,
        availability_receipt,
        CutTransitionProof::ordinary(),
        parent_precommit_receipt,
        emission,
        successor_accounting,
        execution,
        daa_state,
        availability_queue,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}
