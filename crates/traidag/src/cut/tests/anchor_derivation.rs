use super::*;
use crate::ConsensusProfile;
use crate::{
    AdmissionCapacityProfile, CommitteeLimits, DaaControllerState, DaaParameters, FinalizedDaaCut,
    FinalizedHead, PostCutQueueUsage, RegistrationBatchUsage, ResolvedFinalizedState,
    StateCommitment, ValueRoot, disabled_compute_root,
};
use tenrai_primitives::Hash384;

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn empty_usage() -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks: 0,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    }
}

fn empty_queue_usage() -> PostCutQueueUsage {
    PostCutQueueUsage {
        blocks: 0,
        encoded_bytes: 0,
    }
}

fn daa_record(
    parameters: DaaParameters,
    admission: AdmissionCapacityProfile,
    segment: Hash384,
    height: u64,
) -> DaaControllerStateRecord {
    let mut state = DaaControllerState::new(parameters, admission, segment, 0).unwrap();
    for finalized_height in 1..=height {
        (state, _) = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                finalized_height,
                segment,
                admission.profile_id(),
                empty_usage(),
                empty_queue_usage(),
                &[],
            ))
            .unwrap();
    }
    DaaControllerStateRecord::from_state(state)
}

fn resolved(
    profile: ConsensusProfile,
    daa_record: DaaControllerStateRecord,
    height: u64,
) -> ResolvedFinalizedState {
    let state = StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([1; 48]), 0),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        PendingExitQueue::empty().root(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        daa_record.commitment(),
        Hash384([11; 48]),
        disabled_compute_root(),
        profile.params_hash(),
    );
    let rules = profile.execution_rules();
    let head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        height,
        Hash384([12; 48]),
        state.root(),
        Hash384([13; 48]),
        profile.params_hash(),
    );
    ResolvedFinalizedState::new(profile.into(), head, state).unwrap()
}

fn record_for(profile: ConsensusProfile, height: u64) -> DaaControllerStateRecord {
    daa_record(
        profile.daa(),
        profile.admission(),
        profile.controller_segment_id(),
        height,
    )
}

#[test]
fn derives_a_profile_bound_anchor_from_the_predecessor_daa_state() {
    let profile = profile();
    let record = record_for(profile, 1);
    let predecessor = resolved(profile, record, 1);

    let first = derive_finalized_anchor(profile.into(), predecessor, record).unwrap();
    let second = derive_finalized_anchor(profile.into(), predecessor, record).unwrap();
    let controller = record.state().unwrap();

    assert_eq!(first, second);
    assert_eq!(first.cut_id(), predecessor.head().cut_id());
    assert_eq!(first.work_ref(), predecessor.head().cut_id());
    assert_eq!(first.finalized_height(), predecessor.head().height());
    assert_eq!(first.daa_target(), controller.target());
    assert_eq!(
        first.registration_window_version(),
        profile.registration_window_version()
    );
    assert_eq!(
        first.registration_window_heights(),
        profile.operating_work().registration_window_heights()
    );
    assert_eq!(
        first.controller_segment_id(),
        profile.controller_segment_id()
    );
    assert_eq!(
        first.registration_profile_id(),
        profile.admission().profile_id()
    );
    assert_eq!(
        first.work_profile_id(),
        profile.execution_rules().work_profile_id()
    );
}

#[test]
fn rejects_a_daa_record_not_committed_by_the_predecessor() {
    let profile = profile();
    let record = record_for(profile, 1);
    let other = daa_record(profile.daa(), profile.admission(), Hash384([91; 48]), 1);

    assert_eq!(
        derive_finalized_anchor(profile.into(), resolved(profile, record, 1), other),
        Err(FinalizedAnchorDerivationError::DaaRoot)
    );
}

#[test]
fn rejects_a_daa_record_from_another_finalized_height() {
    let profile = profile();
    let record = record_for(profile, 1);
    let predecessor = resolved(profile, record, 2);

    assert_eq!(
        derive_finalized_anchor(profile.into(), predecessor, record),
        Err(FinalizedAnchorDerivationError::DaaRecord(
            DaaStateRecordError::PostStateHeight
        ))
    );
}

#[test]
fn rejects_daa_records_from_another_profile_component() {
    let profile = profile();

    let other_segment = daa_record(profile.daa(), profile.admission(), Hash384([92; 48]), 1);
    assert_eq!(
        derive_finalized_anchor(
            profile.into(),
            resolved(profile, other_segment, 1),
            other_segment
        ),
        Err(FinalizedAnchorDerivationError::DaaControllerSegment)
    );

    let admission = profile.admission();
    let other_admission = AdmissionCapacityProfile::new(
        Hash384([93; 48]),
        admission.registration_limits(),
        admission.queue_limits(),
        admission.maximum_block(),
    )
    .unwrap();
    let other_capacity = daa_record(
        profile.daa(),
        other_admission,
        profile.controller_segment_id(),
        1,
    );
    assert_eq!(
        derive_finalized_anchor(
            profile.into(),
            resolved(profile, other_capacity, 1),
            other_capacity,
        ),
        Err(FinalizedAnchorDerivationError::DaaCapacity)
    );

    let daa = profile.daa();
    let other_parameters = DaaParameters::new(
        daa.initial_target(),
        daa.maximum_target(),
        daa.target_count_numerator(),
        daa.target_count_denominator(),
        daa.half_life_blocks() + 1,
    )
    .unwrap();
    let other_daa = daa_record(
        other_parameters,
        profile.admission(),
        profile.controller_segment_id(),
        1,
    );
    assert_eq!(
        derive_finalized_anchor(profile.into(), resolved(profile, other_daa, 1), other_daa),
        Err(FinalizedAnchorDerivationError::DaaParameters)
    );
}

#[test]
fn anchor_is_scheduled_at_the_predecessor_height() {
    let profile = profile();
    let record = record_for(profile, 1);
    let predecessor = resolved(profile, record, 1);
    let anchor = derive_finalized_anchor(profile.into(), predecessor, record).unwrap();

    assert_eq!(anchor.finalized_height(), 1);
    assert_eq!(
        anchor
            .finalized_height()
            .checked_add(anchor.registration_window_heights()),
        Some(97)
    );
}
