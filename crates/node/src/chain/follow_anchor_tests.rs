use super::*;
use std::collections::BTreeMap;
use tenrai_traidag::{
    AdmissionCapacityProfile, AdmissionQueueLimits, DaaParameters, FinalizedDaaCut,
    MaximumSingleBlock, PostCutQueueUsage, RegistrationBatchLimits, RegistrationBatchUsage, Target,
    ValidatedAnchorRegistration,
};

fn target(value: u64) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn controller() -> DaaControllerState {
    let capacity = AdmissionCapacityProfile::new(
        Hash384([3; 48]),
        RegistrationBatchLimits {
            blocks: 2,
            encoded_bytes: 2_000,
            logical_mass: 2_000,
            authorizations: 2,
        },
        AdmissionQueueLimits {
            blocks: 8,
            encoded_bytes: 8_000,
        },
        MaximumSingleBlock {
            encoded_bytes: 1_000,
            logical_mass: 1_000,
            authorizations: 1,
        },
    )
    .unwrap();
    let parameters = DaaParameters::new(target(1), target(2), 1, 1, 10).unwrap();
    let mut controller =
        DaaControllerState::new(parameters, capacity, Hash384([4; 48]), 0).unwrap();
    let registrations = [ValidatedAnchorRegistration::new(
        0,
        controller.controller_segment_id(),
        controller.capacity_profile_id(),
        2,
    )];
    (controller, _) = controller
        .apply_finalized_cut(FinalizedDaaCut::new(
            1,
            controller.controller_segment_id(),
            controller.capacity_profile_id(),
            RegistrationBatchUsage {
                blocks: 2,
                encoded_bytes: 0,
                logical_mass: 0,
                authorizations: 0,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            &registrations,
        ))
        .unwrap();
    controller
}

#[test]
fn exhausted_anchor_is_refused_before_raw_work_verification() {
    let controller = controller();
    let exhausted = BTreeMap::from([(0, 1)]);

    assert!(matches!(
        ensure_anchor_capacity_in(&controller, 2, &exhausted),
        Err(CutEngineError::Follow(
            FollowError::AnchorRegistrationCapacity
        ))
    ));
}

#[test]
fn next_cut_can_use_its_new_anchor_capacity() {
    let controller = controller();
    let opening = BTreeMap::from([(1, 2)]);

    ensure_anchor_capacity_in(&controller, 2, &opening).unwrap();
}
