use super::controller::{
    ClosedDaaAnchor, DaaControllerError, DaaControllerState, FinalizedDaaCut,
    ValidatedAnchorRegistration,
};
use super::*;
use crate::daa_int::I256;
use tenrai_primitives::{Hash384, params::consensus::REGISTRATION_WINDOW_HEIGHTS};

const SEGMENT_ID: Hash384 = Hash384([7; 48]);
const PROFILE_ID: Hash384 = Hash384([9; 48]);

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn parameters() -> DaaParameters {
    DaaParameters::new(target(1_000), target(8_000), 125, 2, 22_500).unwrap()
}

fn profile(profile_id: Hash384, registration_blocks: u32) -> AdmissionCapacityProfile {
    AdmissionCapacityProfile::new(
        profile_id,
        RegistrationBatchLimits {
            blocks: registration_blocks,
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

fn usage(blocks: u32) -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks,
        encoded_bytes: u64::from(blocks),
        logical_mass: u64::from(blocks),
        authorizations: blocks,
    }
}

const fn queue_usage() -> PostCutQueueUsage {
    PostCutQueueUsage {
        blocks: 0,
        encoded_bytes: 0,
    }
}

fn state(registration_blocks: u32) -> DaaControllerState {
    DaaControllerState::new(
        parameters(),
        profile(PROFILE_ID, registration_blocks),
        SEGMENT_ID,
        0,
    )
    .unwrap()
}

fn registration(anchor_height: u64, blocks: u32) -> ValidatedAnchorRegistration {
    ValidatedAnchorRegistration::new(anchor_height, SEGMENT_ID, PROFILE_ID, blocks)
}

fn cut<'a>(
    height: u64,
    blocks: u32,
    registrations: &'a [ValidatedAnchorRegistration],
) -> FinalizedDaaCut<'a> {
    FinalizedDaaCut::new(
        height,
        SEGMENT_ID,
        PROFILE_ID,
        usage(blocks),
        queue_usage(),
        registrations,
    )
}

fn apply_empty(
    state: DaaControllerState,
    height: u64,
) -> (DaaControllerState, Option<ClosedDaaAnchor>) {
    state.apply_finalized_cut(cut(height, 0, &[])).unwrap()
}

#[test]
fn controller_rejects_early_late_and_duplicate_finalized_heights() {
    let state = state(96);
    assert_eq!(state.controller_segment_id(), SEGMENT_ID);
    assert_eq!(state.capacity_profile_id(), PROFILE_ID);
    assert_eq!(state.origin_anchor(), 0);
    assert_eq!(state.next_finalized_height(), 1);
    assert_eq!(state.target(), parameters().initial_target());
    assert_eq!(
        state.apply_finalized_cut(cut(0, 0, &[])),
        Err(DaaControllerError::NonContiguousFinalizedHeight)
    );
    assert_eq!(
        state.apply_finalized_cut(cut(2, 0, &[])),
        Err(DaaControllerError::NonContiguousFinalizedHeight)
    );

    let (state, closed) = apply_empty(state, 1);
    assert_eq!(closed, None);
    assert_eq!(state.next_closed_anchor(), 0);
    assert_eq!(
        state.apply_finalized_cut(cut(1, 0, &[])),
        Err(DaaControllerError::NonContiguousFinalizedHeight)
    );
}

#[test]
fn next_cut_selection_reserves_capacity_for_the_opening_anchor() {
    let state = state(96);
    assert_eq!(
        state.remaining_anchor_registration_capacity_for_cut(1, 0),
        Ok(96)
    );
    assert_eq!(
        state.remaining_anchor_registration_capacity_for_cut(2, 0),
        Err(DaaControllerError::NonContiguousFinalizedHeight)
    );

    let (state, _) = apply_empty(state, 1);
    assert_eq!(
        state.remaining_anchor_registration_capacity_for_cut(2, 1),
        Ok(96)
    );
}

#[test]
fn controller_closes_only_at_the_exact_window_boundary() {
    let first = [registration(0, 1)];
    let (mut state, closed) = state(96).apply_finalized_cut(cut(1, 1, &first)).unwrap();
    assert_eq!(closed, None);
    for height in 2..REGISTRATION_WINDOW_HEIGHTS {
        let (next, closed) = apply_empty(state, height);
        assert_eq!(closed, None, "height={height}");
        assert_eq!(next.error(), I256::ZERO, "height={height}");
        state = next;
    }

    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS);
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 0);
    assert_eq!(closed.registered_blocks(), 1);
    assert!(!closed.capacity_limited());
    assert_eq!(state.next_closed_anchor(), 1);
    assert_eq!(state.error(), I256::from_i64(123));
}

#[test]
fn final_eligible_registration_is_counted_before_bucket_closes() {
    let mut state = state(96);
    let first = [registration(0, 1)];
    let (next, closed) = state.apply_finalized_cut(cut(1, 1, &first)).unwrap();
    assert_eq!(closed, None);
    state = next;

    for height in 2..REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = apply_empty(state, height);
    }
    let last = [registration(0, 1)];
    let (state, closed) = state
        .apply_finalized_cut(cut(REGISTRATION_WINDOW_HEIGHTS, 1, &last))
        .unwrap();
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 0);
    assert_eq!(closed.registered_blocks(), 2);
    assert!(!closed.capacity_limited());
    assert_eq!(state.error(), I256::from_i64(121));
}

fn close_flagged_bucket(registered_blocks: u32) -> (DaaControllerState, ClosedDaaAnchor) {
    let mut state = state(registered_blocks);
    let registrations = [registration(0, registered_blocks)];
    (state, _) = state
        .apply_finalized_cut(cut(1, registered_blocks, &registrations))
        .unwrap();
    for height in 2..REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = apply_empty(state, height);
    }
    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS);
    (state, closed.unwrap())
}

#[test]
fn capacity_flag_suppresses_only_the_positive_k125_over_2_shortfall() {
    let (state, closed) = close_flagged_bucket(62);
    assert!(closed.capacity_limited());
    assert_eq!(closed.registered_blocks(), 62);
    assert_eq!(state.error(), I256::ZERO);

    let (state, closed) = close_flagged_bucket(63);
    assert!(closed.capacity_limited());
    assert_eq!(closed.registered_blocks(), 63);
    assert_eq!(state.error(), I256::from_i64(-1));
}

#[test]
fn controller_rejects_profile_and_segment_mismatches() {
    let state = state(96);
    let other_profile = Hash384([8; 48]);
    assert_eq!(
        state.apply_finalized_cut(FinalizedDaaCut::new(
            1,
            SEGMENT_ID,
            other_profile,
            usage(0),
            queue_usage(),
            &[],
        )),
        Err(DaaControllerError::CapacityProfileMismatch)
    );
    assert_eq!(
        state.apply_finalized_cut(FinalizedDaaCut::new(
            1,
            Hash384([6; 48]),
            PROFILE_ID,
            usage(0),
            queue_usage(),
            &[],
        )),
        Err(DaaControllerError::ControllerSegmentMismatch)
    );

    let mismatched_registration = [ValidatedAnchorRegistration::new(
        0,
        SEGMENT_ID,
        other_profile,
        1,
    )];
    assert_eq!(
        state.apply_finalized_cut(cut(1, 1, &mismatched_registration)),
        Err(DaaControllerError::CapacityProfileMismatch)
    );
}

#[test]
fn controller_rejects_work_above_the_committed_observation_cap() {
    let state = state(192);
    let cap = state.observation_block_cap();
    assert_eq!(cap, 192);

    assert_eq!(
        state.apply_finalized_cut(cut(1, cap + 1, &[])),
        Err(DaaControllerError::ObservedWorkLimit)
    );

    let oversized_anchor = [registration(0, cap + 1)];
    assert_eq!(
        state.apply_finalized_cut(cut(1, cap, &oversized_anchor)),
        Err(DaaControllerError::AnchorObservationLimit)
    );
}

#[test]
fn an_anchor_cannot_consume_more_than_one_registration_batch() {
    let state = state(u32::MAX);
    let first = [registration(0, u32::MAX)];
    let (state, _) = state.apply_finalized_cut(cut(1, u32::MAX, &first)).unwrap();
    assert_eq!(state.remaining_anchor_registration_capacity(0), Ok(0));
    let second = [registration(0, 1)];
    assert_eq!(
        state.apply_finalized_cut(cut(2, 1, &second)),
        Err(DaaControllerError::AnchorRegistrationLimit)
    );
}

#[test]
fn a_withheld_anchor_cannot_accumulate_work_across_cuts() {
    let bounded_error = I256::from_i64(125 - 2 * 192);
    let state = state(192);
    let first = [registration(0, 192)];
    let (mut state, _) = state.apply_finalized_cut(cut(1, 192, &first)).unwrap();
    assert_eq!(state.error(), I256::ZERO, "one full anchor counts at close");

    for height in 2..=REGISTRATION_WINDOW_HEIGHTS {
        let extra = [registration(0, 1)];
        assert_eq!(
            state.apply_finalized_cut(cut(height, 1, &extra)),
            Err(DaaControllerError::AnchorRegistrationLimit),
            "height={height}"
        );
        (state, _) = apply_empty(state, height);
    }

    assert_eq!(state.error(), bounded_error);
    assert_eq!(
        state.target(),
        parameters().target_from_error(bounded_error).unwrap()
    );
}

#[test]
fn sustained_saturation_keeps_a_sparse_anchor_from_easing_the_target() {
    let mut state = state(192);
    (state, _) = apply_empty(state, 1);

    let saturated = [registration(0, 1), registration(1, 191)];
    (state, _) = state.apply_finalized_cut(cut(2, 192, &saturated)).unwrap();
    let still = [registration(2, 192)];
    (state, _) = state.apply_finalized_cut(cut(3, 192, &still)).unwrap();
    for height in 4..REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = apply_empty(state, height);
    }

    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS);
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 0);
    assert_eq!(closed.registered_blocks(), 1);
    assert!(closed.capacity_limited());
    assert_eq!(state.error(), I256::ZERO);

    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS + 1);
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 1);
    assert_eq!(closed.registered_blocks(), 191);
    assert!(closed.capacity_limited());
    assert_eq!(state.error(), I256::from_i64(125 - 2 * 191));
}

#[test]
fn one_full_batch_leaves_older_anchors_free_to_ease_the_target() {
    let mut state = state(192);
    (state, _) = apply_empty(state, 1);

    let saturated = [registration(0, 1), registration(1, 191)];
    (state, _) = state.apply_finalized_cut(cut(2, 192, &saturated)).unwrap();
    for height in 3..REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = apply_empty(state, height);
    }

    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS);
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 0);
    assert!(!closed.capacity_limited());
    assert_eq!(state.error(), I256::from_i64(125 - 2));

    let (state, closed) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS + 1);
    let closed = closed.unwrap();
    assert_eq!(closed.height(), 1);
    assert!(closed.capacity_limited());
    assert_eq!(state.error(), I256::from_i64(125 - 2 + 125 - 2 * 191));
}

#[test]
fn sparse_work_at_the_maximum_target_banks_no_debt() {
    let mut state = state(192);
    for height in 1..=2_000 {
        let one = [registration(height - 1, 1)];
        (state, _) = state.apply_finalized_cut(cut(height, 1, &one)).unwrap();
    }
    assert_eq!(state.target(), target(8_000));
    assert_eq!(state.error(), I256::from_i64(135_000));

    let full = [registration(2_000, 192)];
    (state, _) = state.apply_finalized_cut(cut(2_001, 192, &full)).unwrap();
    assert_eq!(
        state.target(),
        target(8_000),
        "one full anchor may be one slow cut"
    );
    let next = [registration(2_001, 192)];
    (state, _) = state.apply_finalized_cut(cut(2_002, 192, &next)).unwrap();
    assert!(state.target() < target(8_000));
}

#[test]
fn a_full_anchor_after_a_full_one_counts_its_extra_at_once_and_its_surplus_at_close() {
    let mut state = state(192);
    for height in 1..=3 {
        let full = [registration(height - 1, 192)];
        (state, _) = state.apply_finalized_cut(cut(height, 192, &full)).unwrap();
    }
    let surplus = 125 - 2 * 192;
    assert_eq!(state.error(), I256::from_i64(2 * 3 * surplus));
    for height in 4..REGISTRATION_WINDOW_HEIGHTS {
        (state, _) = apply_empty(state, height);
    }
    (state, _) = apply_empty(state, REGISTRATION_WINDOW_HEIGHTS);
    assert_eq!(state.error(), I256::from_i64(2 * 3 * surplus + surplus));
}

#[test]
fn controller_rejects_an_unrepresentable_origin_height() {
    assert_eq!(
        DaaControllerState::new(parameters(), profile(PROFILE_ID, 96), SEGMENT_ID, u64::MAX),
        Err(DaaControllerError::HeightOverflow)
    );
}

/// The controller rules in plain integers, written without the controller code.
struct Reference {
    cap: u32,
    error: i64,
    floor: i64,
    ceiling: i64,
    buckets: std::collections::BTreeMap<u64, (u32, bool)>,
}

impl Reference {
    fn new(cap: u32) -> Self {
        let ceiling = first_i64(|error| super::tests::reference_target(error) == 8_000);
        let floor = first_i64(|error| super::tests::reference_target(error) > 1) - 1;
        Self {
            cap,
            error: 0,
            floor,
            ceiling,
            buckets: std::collections::BTreeMap::new(),
        }
    }

    fn apply(&mut self, height: u64, registrations: &[(u64, u32)]) {
        let extra = Some(3 * (125 - 2 * i64::from(self.cap))).filter(|value| *value < 0);
        self.buckets.insert(height - 1, (0, false));
        let mut change = 0;
        let mut total = 0;
        for &(anchor, blocks) in registrations {
            let bucket = self.buckets.get_mut(&anchor).unwrap();
            bucket.0 += blocks;
            total += blocks;
            let reached = bucket.0 == self.cap;
            let previous_full = anchor > 0
                && self
                    .buckets
                    .get(&(anchor - 1))
                    .is_some_and(|previous| previous.0 == self.cap);
            if reached && previous_full {
                change += extra.unwrap_or(0);
            }
        }
        if total >= self.cap {
            let sustained = height
                .checked_sub(2)
                .and_then(|previous| self.buckets.get(&previous))
                .is_some_and(|bucket| bucket.1);
            for (anchor, bucket) in &mut self.buckets {
                if height - anchor <= REGISTRATION_WINDOW_HEIGHTS
                    && (sustained || *anchor == height - 1)
                {
                    bucket.1 = true;
                }
            }
        }
        if height >= REGISTRATION_WINDOW_HEIGHTS {
            let (registered, limited) = self
                .buckets
                .remove(&(height - REGISTRATION_WINDOW_HEIGHTS))
                .unwrap();
            if registered > 0 {
                let shortfall = 125 - 2 * i64::from(registered);
                if !(limited && shortfall > 0) {
                    change += shortfall;
                }
            }
        }
        self.error = (self.error + change).clamp(self.floor, self.ceiling);
    }

    fn remaining(&self, anchor: u64) -> u32 {
        self.cap - self.buckets.get(&anchor).map_or(0, |bucket| bucket.0)
    }
}

fn first_i64(test: impl Fn(i64) -> bool) -> i64 {
    let (mut low, mut high) = (-50_000_000_i64, 50_000_000_i64);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if test(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// Idle, sparse, nominal and saturated phases, spread over every anchor that can still register.
fn draw_registrations(
    draw: &mut Draw,
    phase: u64,
    height: u64,
    model: &Reference,
) -> Vec<(u64, u32)> {
    let mut budget = match phase {
        0 => 0,
        1 => 1 + draw.below(3) as u32,
        2 => 50 + draw.below(30) as u32,
        _ => model.cap,
    };
    let oldest = height.saturating_sub(REGISTRATION_WINDOW_HEIGHTS);
    let mut picks = std::collections::BTreeMap::new();
    for _ in 0..4 {
        if budget == 0 {
            break;
        }
        let anchor = if draw.below(2) == 0 {
            height - 1
        } else {
            oldest + draw.below(height - oldest)
        };
        let room = model.remaining(anchor) - picks.get(&anchor).copied().unwrap_or(0);
        let blocks = budget
            .min(room)
            .min(1 + draw.below(u64::from(budget)) as u32);
        if blocks > 0 {
            *picks.entry(anchor).or_insert(0) += blocks;
            budget -= blocks;
        }
    }
    picks.into_iter().collect()
}

#[test]
fn controller_matches_an_independent_reference_through_restarts() {
    let cap = 96;
    let mut model = Reference::new(cap);
    let mut uninterrupted = state(cap);
    let mut restarted = uninterrupted;
    let mut draw = Draw(0x7e57_da7a_5eed_0001);
    let mut phase = 0;
    let (mut at_ceiling, mut at_floor) = (false, false);
    for height in 1..=12_000 {
        phase = match height {
            ..=1_600 => 1,
            1_601..=9_000 => 3,
            _ if draw.below(400) == 0 => draw.below(4),
            _ => phase,
        };
        let picks = draw_registrations(&mut draw, phase, height, &model);
        let registrations: Vec<_> = picks
            .iter()
            .map(|&(anchor, blocks)| registration(anchor, blocks))
            .collect();
        let total = picks.iter().map(|(_, blocks)| blocks).sum();
        model.apply(height, &picks);
        (uninterrupted, _) = uninterrupted
            .apply_finalized_cut(cut(height, total, &registrations))
            .unwrap();
        (restarted, _) = restarted
            .apply_finalized_cut(cut(height, total, &registrations))
            .unwrap();
        if draw.below(50) == 0 {
            let record = DaaControllerStateRecord::from_state(restarted);
            restarted = DaaControllerStateRecord::from_bytes(record.as_bytes())
                .unwrap()
                .state()
                .unwrap();
        }

        assert_eq!(
            uninterrupted.error(),
            I256::from_i64(model.error),
            "height={height}"
        );
        assert_eq!(
            uninterrupted.target(),
            target(super::tests::reference_target(model.error)),
            "height={height}"
        );
        assert_eq!(restarted, uninterrupted, "height={height}");
        at_ceiling |= model.error == model.ceiling;
        at_floor |= model.error == model.floor;
    }
    assert!(at_ceiling && at_floor);
}
