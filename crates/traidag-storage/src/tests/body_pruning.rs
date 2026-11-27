use super::{
    BodyPruningError, BodyPruningLimits, BodyPruningLimitsError, FinalizedCutExecution,
    FinalizedCutExecutionError, MAX_BODY_PRUNING_CUTS_PER_BATCH,
    MAX_BODY_PRUNING_WORK_IDS_PER_BATCH, plan_body_pruning,
};
use crate::{
    CutExecutionRecord, RetentionCheckpoint, RetentionDataKind, RetentionFloors, SnapshotAnchor,
    StoreIdentity,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CutCommitment, DecodedFinalizedHeadRecord, ExecutionSet, FINALIZED_HEAD_RECORD_BYTES,
    FinalizedHead,
};

const PROTOCOL_VERSION: u16 = 7;
const MAX_WORK_IDS: u32 = 256;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn finalized_head(height: u64) -> DecodedFinalizedHeadRecord {
    let mut bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    bytes[48..50].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&height.to_be_bytes());
    bytes[66..114].copy_from_slice(Hash384([4; 48]).as_bytes());
    bytes[114..162].copy_from_slice(Hash384([5; 48]).as_bytes());
    bytes[162..210].copy_from_slice(Hash384([6; 48]).as_bytes());
    bytes[210..258].copy_from_slice(Hash384([3; 48]).as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

fn checkpoint(body_floor: u64, snapshot_height: u64) -> RetentionCheckpoint {
    checkpoint_with_generation(body_floor, snapshot_height, 1)
}

fn checkpoint_with_generation(
    body_floor: u64,
    snapshot_height: u64,
    generation: u64,
) -> RetentionCheckpoint {
    let (snapshot_cut_id, snapshot_state_root) = if snapshot_height == 100 {
        (Hash384([4; 48]), Hash384([5; 48]))
    } else {
        (Hash384([7; 48]), Hash384([8; 48]))
    };
    RetentionCheckpoint::from_finalized_head(
        identity(),
        finalized_head(100),
        SnapshotAnchor::new(
            snapshot_height,
            snapshot_cut_id,
            snapshot_state_root,
            Hash384([9; 48]),
        )
        .unwrap(),
        RetentionFloors::new(0, 0, body_floor, snapshot_height),
        generation,
    )
    .unwrap()
}

fn source(height: u64, markers: &[u8]) -> FinalizedCutExecution {
    let work_ids: Vec<_> = markers
        .iter()
        .map(|marker| Hash384([*marker; 48]))
        .collect();
    let set = ExecutionSet::new(work_ids.clone()).unwrap();
    let cut = CutCommitment::new(
        Hash384([1; 48]),
        PROTOCOL_VERSION,
        height,
        height,
        Hash384([10; 48]),
        set.execution_id(
            Hash384([1; 48]),
            PROTOCOL_VERSION,
            height,
            Hash384([10; 48]),
        ),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([3; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
    );
    let mut head = [0; FINALIZED_HEAD_RECORD_BYTES];
    head[0..48].copy_from_slice(cut.chain_id().as_bytes());
    head[48..50].copy_from_slice(&cut.protocol_version().to_be_bytes());
    head[50..58].copy_from_slice(&cut.height().to_be_bytes());
    head[58..66].copy_from_slice(&cut.pacing_slot().to_be_bytes());
    head[66..114].copy_from_slice(cut.id().as_bytes());
    head[114..162].copy_from_slice(cut.post_state_root().as_bytes());
    head[162..210].copy_from_slice(cut.validator_set_id().as_bytes());
    head[210..258].copy_from_slice(cut.params_hash().as_bytes());
    let finalized = FinalizedHead::decode_record(&head).unwrap();
    let record =
        CutExecutionRecord::from_finalized_cut(finalized, cut, work_ids, MAX_WORK_IDS).unwrap();
    FinalizedCutExecution::verify(record, finalized, cut, MAX_WORK_IDS).unwrap()
}

#[test]
fn selects_only_bodies_before_the_retained_floor() {
    let early = source(89, &[10, 20]);
    let snapshot_cut = source(90, &[30]);
    let plan = plan_body_pruning(
        identity(),
        finalized_head(100),
        checkpoint(95, 100),
        &[early, snapshot_cut],
        None,
        BodyPruningLimits::new(8, 8).unwrap(),
    )
    .unwrap();

    assert_eq!(
        plan.work_body_keys()
            .iter()
            .map(|key| key.work_id())
            .collect::<Vec<_>>(),
        vec![Hash384([10; 48]), Hash384([20; 48]), Hash384([30; 48])]
    );
    assert_eq!(plan.resume_after().unwrap().height(), 90);
}

#[test]
fn current_snapshot_keeps_the_complete_retained_interval() {
    let plan = plan_body_pruning(
        identity(),
        finalized_head(100),
        checkpoint(95, 100),
        &[source(89, &[10]), source(90, &[20]), source(94, &[30])],
        None,
        BodyPruningLimits::new(8, 8).unwrap(),
    )
    .unwrap();

    assert_eq!(plan.work_body_keys().len(), 3);
    assert_eq!(plan.work_body_keys()[2].work_id(), Hash384([30; 48]));
}

#[test]
fn checkpoint_must_be_identity_and_head_bound_before_planning() {
    let ready = checkpoint(95, 100);
    let wrong_identity =
        StoreIdentity::new(Hash384([99; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    assert!(matches!(
        plan_body_pruning(
            wrong_identity,
            finalized_head(100),
            ready,
            &[],
            None,
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::CheckpointIdentity(_))
    ));
    assert!(matches!(
        plan_body_pruning(
            identity(),
            finalized_head(99),
            ready,
            &[],
            None,
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::CheckpointHead(_))
    ));
}

#[test]
fn checkpoint_without_a_snapshot_boundary_cannot_plan_deletion() {
    let blocked = checkpoint(0, 0);
    assert!(!blocked.ready_to_prune());
    assert_eq!(
        plan_body_pruning(
            identity(),
            finalized_head(100),
            blocked,
            &[source(89, &[10])],
            None,
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::CheckpointNotReady)
    );
}

#[test]
fn batches_stop_on_a_complete_cut_and_resume_deterministically() {
    let sources = [source(87, &[10, 20]), source(88, &[30, 40])];
    let limits = BodyPruningLimits::new(8, 3).unwrap();
    let first = plan_body_pruning(
        identity(),
        finalized_head(100),
        checkpoint(95, 100),
        &sources,
        None,
        limits,
    )
    .unwrap();
    assert_eq!(first.work_body_keys().len(), 2);
    assert_eq!(first.resume_after().unwrap().height(), 87);

    let second = plan_body_pruning(
        identity(),
        finalized_head(100),
        checkpoint(95, 100),
        &sources,
        first.resume_after(),
        limits,
    )
    .unwrap();
    assert_eq!(
        second
            .work_body_keys()
            .iter()
            .map(|key| key.work_id())
            .collect::<Vec<_>>(),
        vec![Hash384([30; 48]), Hash384([40; 48])]
    );
}

#[test]
fn cursor_cannot_cross_a_new_retention_checkpoint() {
    let first = plan_body_pruning(
        identity(),
        finalized_head(100),
        checkpoint(95, 100),
        &[source(87, &[20])],
        None,
        BodyPruningLimits::new(8, 8).unwrap(),
    )
    .unwrap();
    assert_eq!(
        plan_body_pruning(
            identity(),
            finalized_head(100),
            checkpoint_with_generation(95, 100, 2),
            &[source(87, &[20])],
            first.resume_after(),
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::CursorCheckpointMismatch)
    );
}

#[test]
fn duplicate_and_future_execution_sources_fail_closed() {
    assert_eq!(
        plan_body_pruning(
            identity(),
            finalized_head(100),
            checkpoint(95, 100),
            &[source(87, &[10]), source(88, &[10])],
            None,
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::DuplicateWorkId)
    );
    assert_eq!(
        plan_body_pruning(
            identity(),
            finalized_head(100),
            checkpoint(95, 100),
            &[source(101, &[10])],
            None,
            BodyPruningLimits::new(8, 8).unwrap(),
        ),
        Err(BodyPruningError::SourceBeyondFinalizedHead)
    );
}

#[test]
fn record_and_batch_limits_are_enforced() {
    assert_eq!(
        BodyPruningLimits::new(0, 1),
        Err(BodyPruningLimitsError::CutRecordLimit)
    );
    assert_eq!(
        BodyPruningLimits::new(1, 0),
        Err(BodyPruningLimitsError::WorkIdLimit)
    );
    assert_eq!(
        BodyPruningLimits::new(MAX_BODY_PRUNING_CUTS_PER_BATCH + 1, 1),
        Err(BodyPruningLimitsError::CutRecordLimit)
    );
    assert_eq!(
        BodyPruningLimits::new(1, MAX_BODY_PRUNING_WORK_IDS_PER_BATCH + 1),
        Err(BodyPruningLimitsError::WorkIdLimit)
    );
    assert_eq!(
        plan_body_pruning(
            identity(),
            finalized_head(100),
            checkpoint(95, 100),
            &[source(87, &[10, 20])],
            None,
            BodyPruningLimits::new(8, 1).unwrap(),
        ),
        Err(BodyPruningError::CutExceedsWorkIdLimit)
    );
}

#[test]
fn source_verification_rejects_a_record_for_another_cut() {
    let source = source(87, &[10]);
    assert_eq!(source.height(), 87);
    assert_eq!(source.work_ids().len(), 1);

    let work_ids = vec![Hash384([10; 48])];
    let set = ExecutionSet::new(work_ids.clone()).unwrap();
    let valid_cut = CutCommitment::new(
        Hash384([1; 48]),
        PROTOCOL_VERSION,
        87,
        87,
        Hash384([10; 48]),
        set.execution_id(Hash384([1; 48]), PROTOCOL_VERSION, 87, Hash384([10; 48])),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([3; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
    );
    let mut head = [0; FINALIZED_HEAD_RECORD_BYTES];
    head[0..48].copy_from_slice(valid_cut.chain_id().as_bytes());
    head[48..50].copy_from_slice(&valid_cut.protocol_version().to_be_bytes());
    head[50..58].copy_from_slice(&valid_cut.height().to_be_bytes());
    head[58..66].copy_from_slice(&valid_cut.pacing_slot().to_be_bytes());
    head[66..114].copy_from_slice(valid_cut.id().as_bytes());
    head[114..162].copy_from_slice(valid_cut.post_state_root().as_bytes());
    head[162..210].copy_from_slice(valid_cut.validator_set_id().as_bytes());
    head[210..258].copy_from_slice(valid_cut.params_hash().as_bytes());
    let finalized = FinalizedHead::decode_record(&head).unwrap();
    let record =
        CutExecutionRecord::from_finalized_cut(finalized, valid_cut, work_ids, MAX_WORK_IDS)
            .unwrap();
    let wrong_cut = CutCommitment::new(
        Hash384([1; 48]),
        PROTOCOL_VERSION,
        87,
        87,
        Hash384([99; 48]),
        Hash384([99; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([3; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
    );
    assert!(matches!(
        FinalizedCutExecution::verify(record, finalized, wrong_cut, MAX_WORK_IDS),
        Err(FinalizedCutExecutionError::Record(_))
    ));
}

#[test]
fn body_floor_is_the_only_history_floor_used_for_work_bodies() {
    let checkpoint = checkpoint(95, 100);
    assert_eq!(checkpoint.floors().floor(RetentionDataKind::Bodies), 95);
    assert_eq!(checkpoint.snapshot().height(), 100);
}
