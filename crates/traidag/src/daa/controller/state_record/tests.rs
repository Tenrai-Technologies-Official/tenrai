use super::*;

const PROFILE_ID: Hash384 = Hash384([3; HASH384_BYTES]);
const SEGMENT_ID: Hash384 = Hash384([4; HASH384_BYTES]);

fn target(value: u64) -> Target {
    let mut bytes = [0; TARGET_BYTES];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn state() -> DaaControllerState {
    let parameters = DaaParameters::new(target(1), target(2), 125, 2, 22_500).unwrap();
    let capacity = AdmissionCapacityProfile::new(
        PROFILE_ID,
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
    DaaControllerState::new(parameters, capacity, SEGMENT_ID, 0).unwrap()
}

fn cut<'a>(
    height: u64,
    blocks: u32,
    registrations: &'a [super::super::ValidatedAnchorRegistration],
) -> super::super::FinalizedDaaCut<'a> {
    super::super::FinalizedDaaCut::new(
        height,
        SEGMENT_ID,
        PROFILE_ID,
        crate::RegistrationBatchUsage {
            blocks,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        },
        crate::PostCutQueueUsage {
            blocks: 0,
            encoded_bytes: 0,
        },
        registrations,
    )
}

fn advance(state: DaaControllerState, height: u64, blocks: u32) -> DaaControllerState {
    let registrations = (blocks != 0).then(|| {
        [super::super::ValidatedAnchorRegistration::new(
            height - 1,
            SEGMENT_ID,
            PROFILE_ID,
            blocks,
        )]
    });
    state
        .apply_finalized_cut(cut(
            height,
            blocks,
            registrations
                .as_ref()
                .map_or(&[], |values| values.as_slice()),
        ))
        .unwrap()
        .0
}

#[test]
fn state_record_round_trips_the_controller_state() {
    let state = state();
    let record = DaaControllerStateRecord::from_state(state);

    assert_eq!(record.as_bytes().len(), DAA_CONTROLLER_STATE_RECORD_BYTES);
    assert_eq!(
        DaaControllerStateRecord::from_bytes(record.as_bytes()),
        Ok(record)
    );
    assert_eq!(record.state(), Ok(state));
}

#[test]
fn state_record_round_trips_a_hardened_target() {
    let parameters =
        DaaParameters::new(target(1_u64 << 56), target(1_u64 << 62), 125, 1, 22_500).unwrap();
    let capacity = AdmissionCapacityProfile::new(
        PROFILE_ID,
        RegistrationBatchLimits {
            blocks: 192,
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
    let mut state = DaaControllerState::new(parameters, capacity, SEGMENT_ID, 0).unwrap();

    let registrations = [super::super::ValidatedAnchorRegistration::new(
        0, SEGMENT_ID, PROFILE_ID, 192,
    )];
    (state, _) = state
        .apply_finalized_cut(cut(1, 192, &registrations))
        .unwrap();
    for height in 2..=REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = state.apply_finalized_cut(cut(height, 0, &[])).unwrap();
    }

    assert!(state.target() < parameters.initial_target());
    let record = DaaControllerStateRecord::from_state(state);
    assert_eq!(
        DaaControllerStateRecord::from_bytes(record.as_bytes()),
        Ok(record)
    );
    assert_eq!(record.state(), Ok(state));
}

#[test]
fn restored_controller_keeps_the_same_retarget_trajectory() {
    let mut uninterrupted = state();
    for height in 1..=64 {
        let blocks = if height % 3 == 0 { 1 } else { 0 };
        uninterrupted = advance(uninterrupted, height, blocks);
    }

    let restored = DaaControllerStateRecord::from_state(uninterrupted);
    let mut resumed = DaaControllerStateRecord::from_bytes(restored.as_bytes())
        .unwrap()
        .state()
        .unwrap();
    assert_eq!(resumed, uninterrupted);

    for height in 65..=128 {
        let blocks = if height % 3 == 0 { 1 } else { 0 };
        uninterrupted = advance(uninterrupted, height, blocks);
        resumed = advance(resumed, height, blocks);
        assert_eq!(resumed, uninterrupted, "height={height}");
    }
}

#[test]
fn state_record_rejects_noncanonical_empty_bucket_data() {
    let record = DaaControllerStateRecord::from_state(state());
    let mut bytes = *record.as_bytes();
    bytes[BUCKETS_OFFSET + 1] = 1;

    assert_eq!(
        DaaControllerStateRecord::from_bytes(&bytes),
        Err(DaaStateRecordError::EmptyBucket)
    );
}

#[test]
fn state_record_commitment_binds_every_encoded_byte() {
    let first = DaaControllerStateRecord::from_state(state());
    let mut bytes = *first.as_bytes();
    bytes[BUCKETS_OFFSET + 1] = 1;
    let second = DaaControllerStateRecord { bytes };

    assert_ne!(first.commitment(), second.commitment());
}

#[test]
fn state_record_rejects_a_missing_open_anchor_bucket() {
    let mut state = state();
    let cut = super::super::FinalizedDaaCut::new(
        1,
        Hash384([4; HASH384_BYTES]),
        Hash384([3; HASH384_BYTES]),
        crate::RegistrationBatchUsage {
            blocks: 0,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        },
        crate::PostCutQueueUsage {
            blocks: 0,
            encoded_bytes: 0,
        },
        &[],
    );
    (state, _) = state.apply_finalized_cut(cut).unwrap();

    let record = DaaControllerStateRecord::from_state(state);
    let mut bytes = *record.as_bytes();
    bytes[BUCKETS_OFFSET] = 0;
    bytes[BUCKETS_OFFSET + 1..BUCKETS_OFFSET + BUCKET_BYTES].fill(0);

    assert_eq!(
        DaaControllerStateRecord::from_bytes(&bytes),
        Err(DaaStateRecordError::State)
    );
}

#[test]
fn state_record_rejects_a_bucket_above_the_registration_cap() {
    let mut state = state();
    let cut = super::super::FinalizedDaaCut::new(
        1,
        Hash384([4; HASH384_BYTES]),
        Hash384([3; HASH384_BYTES]),
        crate::RegistrationBatchUsage {
            blocks: 0,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        },
        crate::PostCutQueueUsage {
            blocks: 0,
            encoded_bytes: 0,
        },
        &[],
    );
    (state, _) = state.apply_finalized_cut(cut).unwrap();

    let record = DaaControllerStateRecord::from_state(state);
    let mut bytes = *record.as_bytes();
    let count = BUCKETS_OFFSET + 1 + 8;
    bytes[count..count + 4].copy_from_slice(&97_u32.to_be_bytes());

    assert_eq!(
        DaaControllerStateRecord::from_bytes(&bytes),
        Err(DaaStateRecordError::BucketCount)
    );
}
