use super::*;

fn profile() -> AdmissionCapacityProfile {
    AdmissionCapacityProfile::new(
        Hash384([9; 48]),
        RegistrationBatchLimits {
            blocks: 10,
            encoded_bytes: 100,
            logical_mass: 200,
            authorizations: 20,
        },
        AdmissionQueueLimits {
            blocks: 30,
            encoded_bytes: 300,
        },
        MaximumSingleBlock {
            encoded_bytes: 40,
            logical_mass: 50,
            authorizations: 4,
        },
    )
    .expect("test profile is valid")
}

fn registration() -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks: 5,
        encoded_bytes: 50,
        logical_mass: 100,
        authorizations: 10,
    }
}

fn queue() -> PostCutQueueUsage {
    PostCutQueueUsage {
        blocks: 10,
        encoded_bytes: 100,
    }
}

#[test]
fn profile_keeps_a_non_mutable_profile_binding() {
    let active = Hash384([9; 48]);
    assert_eq!(profile().profile_id(), active);
    assert_eq!(profile().require_profile(active), Ok(()));
    assert_eq!(
        profile().require_profile(Hash384([8; 48])),
        Err(CapacityProfileError::ProfileMismatch)
    );
}

#[test]
fn exact_registration_block_headroom_is_not_limited() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                blocks: 9,
                ..registration()
            },
            queue(),
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                blocks: 10,
                ..registration()
            },
            queue(),
        ),
        Ok(true)
    );
}

#[test]
fn registration_byte_headroom_is_strict() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                encoded_bytes: 60,
                ..registration()
            },
            queue(),
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                encoded_bytes: 61,
                ..registration()
            },
            queue(),
        ),
        Ok(true)
    );
}

#[test]
fn registration_mass_headroom_is_strict() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                logical_mass: 150,
                ..registration()
            },
            queue(),
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                logical_mass: 151,
                ..registration()
            },
            queue(),
        ),
        Ok(true)
    );
}

#[test]
fn registration_authorization_headroom_is_strict() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                authorizations: 16,
                ..registration()
            },
            queue(),
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            RegistrationBatchUsage {
                authorizations: 17,
                ..registration()
            },
            queue(),
        ),
        Ok(true)
    );
}

#[test]
fn queue_block_headroom_is_strict() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            registration(),
            PostCutQueueUsage {
                blocks: 29,
                ..queue()
            },
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            registration(),
            PostCutQueueUsage {
                blocks: 30,
                ..queue()
            },
        ),
        Ok(true)
    );
}

#[test]
fn queue_byte_headroom_is_strict() {
    assert_eq!(
        profile().capacity_limited_after_cut(
            registration(),
            PostCutQueueUsage {
                encoded_bytes: 260,
                ..queue()
            },
        ),
        Ok(false)
    );
    assert_eq!(
        profile().capacity_limited_after_cut(
            registration(),
            PostCutQueueUsage {
                encoded_bytes: 261,
                ..queue()
            },
        ),
        Ok(true)
    );
}

#[test]
fn post_cut_usage_cannot_exceed_any_cap() {
    let registration = registration();
    let queue = queue();
    let cases = [
        (
            RegistrationBatchUsage {
                blocks: 11,
                ..registration
            },
            queue,
        ),
        (
            RegistrationBatchUsage {
                encoded_bytes: 101,
                ..registration
            },
            queue,
        ),
        (
            RegistrationBatchUsage {
                logical_mass: 201,
                ..registration
            },
            queue,
        ),
        (
            RegistrationBatchUsage {
                authorizations: 21,
                ..registration
            },
            queue,
        ),
        (
            registration,
            PostCutQueueUsage {
                blocks: 31,
                ..queue
            },
        ),
        (
            registration,
            PostCutQueueUsage {
                encoded_bytes: 301,
                ..queue
            },
        ),
    ];
    for (registration, queue) in cases {
        assert_eq!(
            profile().capacity_limited_after_cut(registration, queue),
            Err(CapacityProfileError::UsageExceedsCapacity)
        );
    }
}

#[test]
fn invalid_profiles_are_rejected_before_use() {
    let base = profile();
    assert_eq!(
        AdmissionCapacityProfile::new(
            Hash384::ZERO,
            base.registration_limits(),
            base.queue_limits(),
            base.maximum_block(),
        ),
        Err(CapacityProfileError::ZeroProfileId)
    );
    assert_eq!(
        AdmissionCapacityProfile::new(
            Hash384([1; 48]),
            RegistrationBatchLimits {
                blocks: 0,
                ..base.registration_limits()
            },
            base.queue_limits(),
            base.maximum_block(),
        ),
        Err(CapacityProfileError::ZeroLimit)
    );
    assert_eq!(
        AdmissionCapacityProfile::new(
            Hash384([1; 48]),
            RegistrationBatchLimits {
                encoded_bytes: 39,
                ..base.registration_limits()
            },
            base.queue_limits(),
            base.maximum_block(),
        ),
        Err(CapacityProfileError::BlockExceedsRegistrationCapacity)
    );
    assert_eq!(
        AdmissionCapacityProfile::new(
            Hash384([1; 48]),
            base.registration_limits(),
            AdmissionQueueLimits {
                encoded_bytes: 39,
                ..base.queue_limits()
            },
            base.maximum_block(),
        ),
        Err(CapacityProfileError::BlockExceedsQueueCapacity)
    );
}
