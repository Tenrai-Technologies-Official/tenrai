use super::archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY;
use super::install::{
    ApplicationColumn, ApplicationRecord, CertifiedCutInstall, CertifiedCutInstallError,
    CertifiedCutInstallLimits, CertifiedCutRecordLimits, ExpectedFinalizedHead, StateWrite,
};
use super::{GenesisBootstrapError, TraiDagStore, schema};
use crate::certified_record::test_availability_receipt;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{
    AvailableWorkRecord, CommitBudgetError, CommitBudgetLimits, CommitFootprint,
    CutAvailabilityRecord, CutAvailabilityRecordLimits, CutExecutionRecord,
    CutExecutionRecordError, CutRegistrationRecord, MAX_CUT_REGISTRATION_ENTRIES,
    RawCertifiedCutRecord, StoreIdentity,
};
use rocksdb::IteratorMode;
use std::path::Path;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::pos::CutTransitionProof;
use tenrai_traidag::pos::PendingExitQueue;
use tenrai_traidag::{
    AdmissionCapacityProfile, AdmissionQueueLimits, AvailabilityAnchor, AvailabilityAnchors,
    AvailabilityQueue, AvailabilityQueueEntry, AvailabilitySelectionContext,
    AvailabilityTransition, Certificate, CertificateSignature, CutCandidate, CutCommitment,
    DaaControllerState, DaaControllerStateRecord, DaaParameters, EmissionAccounting,
    EmissionAccountingRecord, EmissionPolicy, EmissionState, EmissionStateRecord, ExecutionSet,
    FinalizedDaaCut, FinalizedHead, KeyRegistry, MaximumSingleBlock, ParentPrecommitReceipt,
    ParentSet, PostCutQueueUsage, RegistrationBatch, RegistrationBatchLimits,
    RegistrationBatchUsage, StateCommitment, Target, ValueRoot, Vote, VoteBody, VotePhase,
    WorkBody, WorkHeader, disabled_compute_root,
};

#[path = "install/execution.rs"]
mod execution;
pub(in crate::rocks) use execution::*;

const VERSION: u16 = 1;
pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

fn availability_receipt(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    validator_set_id: Hash384,
) -> tenrai_traidag::AvailabilityReceipt {
    test_availability_receipt(
        identity.chain_id(),
        VERSION,
        identity.params_hash(),
        height.checked_sub(1).unwrap(),
        previous,
        validator_set_id,
        height,
    )
}

fn daa_target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn daa_state_record(height: u64) -> DaaControllerStateRecord {
    let parameters = DaaParameters::new(daa_target(1), daa_target(2), 125, 2, 22_500).unwrap();
    let capacity = AdmissionCapacityProfile::new(
        hash(201),
        RegistrationBatchLimits {
            blocks: 96,
            encoded_bytes: 4_000_000,
            logical_mass: 8_000_000,
            authorizations: 32_000,
        },
        AdmissionQueueLimits {
            blocks: 512,
            encoded_bytes: 16_000_000,
        },
        MaximumSingleBlock {
            encoded_bytes: 40_000,
            logical_mass: 80_000,
            authorizations: 320,
        },
    )
    .unwrap();
    let mut state = DaaControllerState::new(parameters, capacity, hash(200), 0).unwrap();

    for finalized_height in 1..=height {
        let cut = FinalizedDaaCut::new(
            finalized_height,
            hash(200),
            hash(201),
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
        );
        (state, _) = state.apply_finalized_cut(cut).unwrap();
    }
    DaaControllerStateRecord::from_state(state)
}

fn emission_state_record(height: u64) -> EmissionStateRecord {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let mut state = EmissionState::new(policy).unwrap();
    for _ in 0..height {
        state.next_cut_reward().unwrap();
    }
    state.record()
}

fn emission_accounting_record(height: u64, chain_id: Hash384) -> EmissionAccountingRecord {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let mut accounting = EmissionAccounting::new(policy, chain_id).unwrap();
    let mut emission = EmissionState::new(policy).unwrap();
    for _ in 0..height {
        let previous = emission.clone();
        emission.next_cut_reward().unwrap();
        accounting
            .apply_schedule_successor(&previous, emission.record())
            .unwrap();
    }
    accounting.record()
}

pub(super) fn state(
    height: u64,
    chain_id: Hash384,
    params_hash: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        VERSION,
        height,
        ValueRoot::new(hash(marker), u128::from(marker) + 1),
        hash(marker.wrapping_add(1)),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        KeyRegistry::empty().root(),
        hash(marker.wrapping_add(4)),
        PendingExitQueue::empty().root(),
        hash(marker.wrapping_add(5)),
        hash(marker.wrapping_add(6)),
        emission_state_record(height).commitment(),
        emission_accounting_record(height, chain_id).commitment(),
        daa_state_record(height).commitment(),
        hash(marker.wrapping_add(9)),
        disabled_compute_root(),
        params_hash,
    )
}

fn record(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    marker: u8,
) -> RawCertifiedCutRecord {
    record_with_work_ids(identity, previous, height, marker, &[])
}

fn record_with_state_and_work_ids(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    marker: u8,
    state: StateCommitment,
    work_ids: &[Hash384],
) -> RawCertifiedCutRecord {
    let execution = ExecutionSet::new(work_ids.to_vec()).unwrap();
    let availability_receipt = availability_receipt(identity, previous, height, hash(6));
    let parent_precommit_receipt = ParentPrecommitReceipt::not_sampled();
    let candidate = CutCandidate::new(
        CutCommitment::new(
            identity.chain_id(),
            VERSION,
            height,
            height,
            previous,
            execution.execution_id(identity.chain_id(), VERSION, height, previous),
            hash(marker.wrapping_add(12)),
            state.root(),
            hash(6),
            identity.params_hash(),
            hash(marker.wrapping_add(13)),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            parent_precommit_receipt.id(),
        ),
        state,
    )
    .unwrap();
    let certificate = Certificate::new(
        VoteBody::new(
            identity.chain_id(),
            VERSION,
            hash(6),
            height,
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [marker; 3_309],
        }],
    )
    .unwrap();
    RawCertifiedCutRecord::new(
        candidate,
        certificate,
        availability_receipt,
        CutTransitionProof::ordinary(),
        parent_precommit_receipt,
    )
    .unwrap()
}

pub(super) fn record_with_state(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    marker: u8,
    state: StateCommitment,
) -> RawCertifiedCutRecord {
    record_with_state_and_work_ids(identity, previous, height, marker, state, &[])
}

fn record_with_work_ids(
    identity: StoreIdentity,
    previous: Hash384,
    height: u64,
    marker: u8,
    work_ids: &[Hash384],
) -> RawCertifiedCutRecord {
    record_with_state_and_work_ids(
        identity,
        previous,
        height,
        marker,
        state(height, identity.chain_id(), identity.params_hash(), marker),
        work_ids,
    )
}

fn record_with_signed_certificate(
    record: &RawCertifiedCutRecord,
    signer: &MlDsa65KeygenSeed,
    randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
) -> RawCertifiedCutRecord {
    let candidate = record.candidate();
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        signer,
        randomness,
    )
    .unwrap();
    RawCertifiedCutRecord::new(
        candidate,
        Certificate::from_votes(vec![vote]).unwrap(),
        record.availability_receipt().clone(),
        CutTransitionProof::ordinary(),
        record.parent_precommit_receipt().clone(),
    )
    .unwrap()
}

#[path = "install/recovery.rs"]
mod recovery;
