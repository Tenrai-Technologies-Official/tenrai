use super::*;
use crate::daa_int::I256;
use tenrai_primitives::{Hash384, params::consensus::REGISTRATION_WINDOW_HEIGHTS};

const SEGMENT_ID: Hash384 = Hash384([7; 48]);
const PROFILE_ID: Hash384 = Hash384([9; 48]);
const INITIAL_TARGET: u64 = 1_u64 << 56;
const MAXIMUM_TARGET: u64 = 1_u64 << 62;

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn target_value(target: Target) -> u64 {
    u64::from_be_bytes(target.to_be_bytes()[24..].try_into().unwrap())
}

fn capacity(profile: OperatingWorkProfile) -> AdmissionCapacityProfile {
    AdmissionCapacityProfile::new(
        PROFILE_ID,
        RegistrationBatchLimits {
            blocks: profile.registration_block_cap(),
            encoded_bytes: u64::MAX,
            logical_mass: u64::MAX,
            authorizations: u32::MAX,
        },
        AdmissionQueueLimits {
            blocks: u32::MAX,
            encoded_bytes: u64::MAX,
        },
        MaximumSingleBlock {
            encoded_bytes: 1,
            logical_mass: 1,
            authorizations: 1,
        },
    )
    .unwrap()
}

fn state(profile: OperatingWorkProfile) -> DaaControllerState {
    DaaControllerState::new(
        profile
            .daa_parameters(target(INITIAL_TARGET), target(MAXIMUM_TARGET))
            .unwrap(),
        capacity(profile),
        SEGMENT_ID,
        0,
    )
    .unwrap()
}

fn usage(blocks: u32) -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    }
}

const fn queue_usage() -> PostCutQueueUsage {
    PostCutQueueUsage {
        blocks: 0,
        encoded_bytes: 0,
    }
}

fn advance(state: DaaControllerState, height: u64, blocks: u32) -> DaaControllerState {
    let registrations = (blocks != 0).then(|| {
        [ValidatedAnchorRegistration::new(
            height - 1,
            SEGMENT_ID,
            PROFILE_ID,
            blocks,
        )]
    });
    state
        .apply_finalized_cut(FinalizedDaaCut::new(
            height,
            SEGMENT_ID,
            PROFILE_ID,
            usage(blocks),
            queue_usage(),
            registrations
                .as_ref()
                .map_or(&[], |values| values.as_slice()),
        ))
        .unwrap()
        .0
}

fn expected_blocks(profile: OperatingWorkProfile) -> u32 {
    profile.expected_work_per_cut().unwrap().ceil().unwrap()
}

fn close_all_anchors(
    mut state: DaaControllerState,
    profile: OperatingWorkProfile,
    blocks: u32,
) -> DaaControllerState {
    for height in 1..=profile.registration_window_heights() {
        state = advance(state, height, blocks);
    }
    state
}

#[test]
fn nominal_registered_work_keeps_each_profile_at_its_initial_target() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let initial = state(profile).target();
        let state = close_all_anchors(state(profile), profile, expected_blocks(profile));
        assert_eq!(state.target(), initial);
        assert_eq!(state.error(), crate::daa_int::I256::ZERO);
    }
}

#[test]
fn controller_observation_cap_matches_each_committed_profile() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let controller = state(profile);
        assert_eq!(
            controller.observation_block_cap(),
            profile.maximum_observed_blocks_per_anchor(),
            "profile={profile:?}"
        );

        let cap = controller.observation_block_cap();
        assert_eq!(
            controller.apply_finalized_cut(FinalizedDaaCut::new(
                1,
                SEGMENT_ID,
                PROFILE_ID,
                usage(cap + 1),
                queue_usage(),
                &[],
            )),
            Err(DaaControllerError::ObservedWorkLimit),
            "profile={profile:?}"
        );
    }
}

#[test]
fn a_saturated_registration_batch_contributes_only_its_bounded_count() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let state = close_all_anchors(state(profile), profile, profile.registration_block_cap());
        assert!(state.error().is_negative());
        assert!(state.target() < target(INITIAL_TARGET));
    }
}

#[test]
fn profile_anchor_caps_bound_a_single_target_update() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let mut state = state(profile);
        let cap = profile.registration_block_cap();
        let first = [ValidatedAnchorRegistration::new(
            0, SEGMENT_ID, PROFILE_ID, cap,
        )];
        (state, _) = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                1,
                SEGMENT_ID,
                PROFILE_ID,
                usage(cap),
                queue_usage(),
                &first,
            ))
            .unwrap();

        for height in 2..=REGISTRATION_WINDOW_HEIGHTS {
            let excess = [ValidatedAnchorRegistration::new(
                0, SEGMENT_ID, PROFILE_ID, 1,
            )];
            assert_eq!(
                state.apply_finalized_cut(FinalizedDaaCut::new(
                    height,
                    SEGMENT_ID,
                    PROFILE_ID,
                    usage(1),
                    queue_usage(),
                    &excess,
                )),
                Err(DaaControllerError::AnchorRegistrationLimit),
                "profile={profile:?}, height={height}"
            );
            state = advance(state, height, 0);
        }

        let expected = i64::from(expected_blocks(profile)) - i64::from(cap);
        let parameters = profile
            .daa_parameters(target(INITIAL_TARGET), target(MAXIMUM_TARGET))
            .unwrap();
        assert_eq!(state.error(), I256::from_i64(expected));
        assert_eq!(
            state.target(),
            parameters
                .target_from_error(I256::from_i64(expected))
                .unwrap()
        );
    }
}

#[test]
fn one_capped_anchor_has_a_small_integer_bounded_retarget() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let mut state = state(profile);
        let initial = state.target();
        let cap = profile.maximum_observed_blocks_per_anchor();
        let capped = [ValidatedAnchorRegistration::new(
            0, SEGMENT_ID, PROFILE_ID, cap,
        )];
        (state, _) = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                1,
                SEGMENT_ID,
                PROFILE_ID,
                usage(cap),
                queue_usage(),
                &capped,
            ))
            .unwrap();
        for height in 2..=profile.registration_window_heights() {
            state = advance(state, height, 0);
        }
        let target = target_value(state.target());

        assert_eq!(
            state.error(),
            I256::from_i64(i64::from(expected_blocks(profile)) - i64::from(cap)),
            "profile={profile:?}"
        );
        assert!(target < target_value(initial), "profile={profile:?}");
        assert!(
            u128::from(target) * 10_000 > u128::from(target_value(initial)) * 9_800,
            "profile={profile:?}, target={target}"
        );
    }
}

#[test]
fn no_registered_work_leaves_the_target_alone() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let mut state = state(profile);
        for height in 1..=(profile.registration_window_heights() + 1_000) {
            state = advance(state, height, 0);
        }
        assert_eq!(target_value(state.target()), INITIAL_TARGET);
        assert_eq!(state.error(), I256::ZERO);
    }
}

#[test]
fn one_block_per_anchor_reaches_one_target_doubling_after_the_parameterized_work_halflife() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let shortfall = u64::from(expected_blocks(profile)) - 1;
        let half_life = profile
            .daa_parameters(target(INITIAL_TARGET), target(MAXIMUM_TARGET))
            .unwrap()
            .half_life_blocks();
        let closes = half_life.div_ceil(shortfall);
        let last = profile.registration_window_heights() + closes - 1;

        let mut state = state(profile);
        for height in 1..last {
            state = advance(state, height, 1);
        }
        assert!(
            target_value(state.target()) < INITIAL_TARGET * 2,
            "profile={profile:?}"
        );
        state = advance(state, last, 1);
        assert!(
            target_value(state.target()) >= INITIAL_TARGET * 2,
            "profile={profile:?}"
        );
    }
}

#[test]
fn sustained_registered_capacity_has_a_bounded_target_response() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let expected = expected_blocks(profile);
        let registered = expected
            .saturating_mul(6)
            .min(profile.registration_block_cap());
        let mut state = state(profile);
        let checkpoints = [
            profile.registration_window_heights(),
            profile.registration_window_heights() + 60,
            profile.registration_window_heights() + 120,
            profile.registration_window_heights() + 240,
            profile.registration_window_heights() + 480,
        ];
        let mut previous_target = state.target();
        for height in 1..=*checkpoints.last().unwrap() {
            state = advance(state, height, registered);
            if checkpoints.contains(&height) {
                assert!(
                    state.target() < previous_target,
                    "profile={profile:?}, height={height}"
                );
                previous_target = state.target();
            }
        }
        let cuts = i64::try_from(*checkpoints.last().unwrap()).unwrap();
        let window = i64::try_from(profile.registration_window_heights()).unwrap();
        let surplus = i64::from(expected) - i64::from(registered);
        let expected_error = (3 * (cuts - 1) + (cuts - window + 1)) * surplus;
        assert_eq!(state.error(), I256::from_i64(expected_error));
        let parameters = profile
            .daa_parameters(target(INITIAL_TARGET), target(MAXIMUM_TARGET))
            .unwrap();
        assert_eq!(
            state.target(),
            parameters
                .target_from_error(I256::from_i64(expected_error))
                .unwrap()
        );
    }
}

struct MeanRate {
    multiplier: u64,
    remainder: u128,
}

impl MeanRate {
    const fn new(multiplier: u64) -> Self {
        Self {
            multiplier,
            remainder: 0,
        }
    }

    fn next(&mut self, profile: OperatingWorkProfile, target: Target) -> u32 {
        let expected = u128::from(expected_blocks(profile));
        let numerator = expected
            .checked_mul(u128::from(self.multiplier))
            .and_then(|value| value.checked_mul(u128::from(target_value(target))))
            .and_then(|value| value.checked_add(self.remainder))
            .unwrap();
        let blocks = numerator / u128::from(INITIAL_TARGET);
        self.remainder = numerator % u128::from(INITIAL_TARGET);
        u32::try_from(blocks).unwrap()
    }
}

#[test]
fn sixfold_registered_work_recovers_toward_the_expected_rate() {
    for profile in [
        OperatingWorkProfile::release(),
        OperatingWorkProfile::testnet_100(),
    ] {
        let mut state = state(profile);
        let mut rate = MeanRate::new(6);
        let expected = expected_blocks(profile);
        let cap = profile.registration_block_cap();
        let half_life_cuts = profile.daa_half_life_work_blocks() / u64::from(expected);
        let end = profile.registration_window_heights() + 10 * half_life_cuts;
        let mut under_cap_at = None;
        let mut lowest = u32::MAX;
        for height in 1..=end {
            let raw = rate.next(profile, state.target());
            if height == 1 {
                assert_eq!(raw, expected.saturating_mul(6));
            }
            if raw < cap {
                under_cap_at.get_or_insert(height);
            }
            if under_cap_at.is_some() {
                lowest = lowest.min(raw);
            }
            state = advance(state, height, raw.min(cap));
        }
        let under_cap_at = under_cap_at.unwrap();
        assert!(
            under_cap_at < 2 * half_life_cuts,
            "profile={profile:?}, under_cap_at={under_cap_at}"
        );
        assert!(
            u64::from(lowest) * 100 >= u64::from(expected) * 98,
            "profile={profile:?}, lowest={lowest}"
        );
        assert_eq!(rate.next(profile, state.target()), expected);
        let target = target_value(state.target());
        assert!(
            target > INITIAL_TARGET / 7 && target < INITIAL_TARGET / 5,
            "profile={profile:?}, target={target}"
        );
    }
}
