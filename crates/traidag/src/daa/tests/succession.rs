use super::controller::{
    DaaControllerError, DaaControllerState, DaaControllerStateRecord, FinalizedDaaCut,
    ValidatedAnchorRegistration,
};
use super::*;
use crate::daa_int::I256;
use tenrai_primitives::{Hash384, params::consensus::REGISTRATION_WINDOW_HEIGHTS};

const OLD_SEGMENT: Hash384 = Hash384([7; 48]);
const OLD_PROFILE: Hash384 = Hash384([9; 48]);
const NEW_SEGMENT: Hash384 = Hash384([8; 48]);
const NEW_PROFILE: Hash384 = Hash384([10; 48]);

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn value(target: Target) -> u64 {
    u64::from_be_bytes(target.to_be_bytes()[24..].try_into().unwrap())
}

/// 125 blocks a cut with a half-life of 22,500 blocks, as on mainnet.
fn slower() -> DaaParameters {
    DaaParameters::new(target(1 << 40), target(1 << 50), 125, 1, 22_500).unwrap()
}

/// 150 blocks a cut with a half-life of 45,000 blocks, as on Testnet100.
fn faster() -> DaaParameters {
    DaaParameters::new(target(1 << 40), target(1 << 50), 150, 1, 45_000).unwrap()
}

fn capacity(profile_id: Hash384, registration_blocks: u32) -> AdmissionCapacityProfile {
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

/// Applies a cut that registers `blocks` blocks mined on the cut before it.
fn advance(
    state: DaaControllerState,
    ids: (Hash384, Hash384),
    blocks: u32,
) -> (DaaControllerState, Option<ClosedDaaAnchor>) {
    let height = state.next_finalized_height();
    let registrations = [ValidatedAnchorRegistration::new(
        height - 1,
        ids.0,
        ids.1,
        blocks,
    )];
    let registrations = if blocks == 0 {
        &registrations[..0]
    } else {
        &registrations[..]
    };
    state
        .apply_finalized_cut(FinalizedDaaCut::new(
            height,
            ids.0,
            ids.1,
            RegistrationBatchUsage {
                blocks,
                encoded_bytes: u64::from(blocks),
                logical_mass: u64::from(blocks),
                authorizations: blocks,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            registrations,
        ))
        .unwrap()
}

/// A controller that ran `cuts` cuts with 50 blocks each, well under its 125.
fn before(cuts: u64) -> DaaControllerState {
    let mut state =
        DaaControllerState::new(slower(), capacity(OLD_PROFILE, 250), OLD_SEGMENT, 0).unwrap();
    for _ in 0..cuts {
        (state, _) = advance(state, (OLD_SEGMENT, OLD_PROFILE), 50);
    }
    state
}

fn succeeded(before: DaaControllerState) -> DaaControllerState {
    before
        .succeed(faster(), capacity(NEW_PROFILE, 300), NEW_SEGMENT)
        .unwrap()
}

#[test]
fn a_successor_segment_starts_where_the_target_was() {
    let before = before(200);
    assert!(
        before.target() > slower().initial_target(),
        "too few blocks eased the target"
    );
    let after = succeeded(before);

    assert_eq!(after.controller_segment_id(), NEW_SEGMENT);
    assert_eq!(after.capacity_profile_id(), NEW_PROFILE);
    assert_eq!(after.parameters(), faster());
    assert_eq!(after.origin_anchor(), 200);
    assert_eq!(after.next_finalized_height(), 201);
    assert_eq!(after.next_closed_anchor(), before.next_closed_anchor());
    let (was, now) = (value(before.target()), value(after.target()));
    assert!(
        was.abs_diff(now) * 10_000 < was,
        "the target moved from {was} to {now}"
    );
    assert_eq!(
        after.target(),
        faster().target_from_error(after.error()).unwrap()
    );
    let record = DaaControllerStateRecord::from_state(after);
    assert_eq!(
        DaaControllerStateRecord::from_bytes(record.as_bytes())
            .unwrap()
            .state(),
        Ok(after)
    );
}

#[test]
fn another_starting_target_begins_the_segment_there() {
    let restarted = DaaParameters::new(target(1 << 30), target(1 << 50), 150, 1, 45_000).unwrap();
    let after = before(200)
        .succeed(restarted, capacity(NEW_PROFILE, 300), NEW_SEGMENT)
        .unwrap();

    assert_eq!(after.error(), I256::ZERO);
    assert_eq!(after.target(), restarted.initial_target());
}

#[test]
fn anchors_left_open_close_on_time_without_taking_work_or_moving_the_target() {
    let before = before(200);
    let mut state = succeeded(before);
    let carried_target = state.target();
    let first_open = before.next_closed_anchor();
    assert_eq!(first_open, 200 - REGISTRATION_WINDOW_HEIGHTS + 1);

    assert_eq!(state.remaining_anchor_registration_capacity(199), Ok(0));
    let late = [ValidatedAnchorRegistration::new(
        199,
        NEW_SEGMENT,
        NEW_PROFILE,
        1,
    )];
    assert_eq!(
        state.apply_finalized_cut(FinalizedDaaCut::new(
            201,
            NEW_SEGMENT,
            NEW_PROFILE,
            RegistrationBatchUsage {
                blocks: 1,
                encoded_bytes: 1,
                logical_mass: 1,
                authorizations: 1,
            },
            PostCutQueueUsage {
                blocks: 0,
                encoded_bytes: 0,
            },
            &late,
        )),
        Err(DaaControllerError::RegistrationOutsideWindow)
    );

    // Old-segment anchors keep closing until the first new anchor matures.
    for offset in 0..REGISTRATION_WINDOW_HEIGHTS - 1 {
        let (next, closed) = advance(state, (NEW_SEGMENT, NEW_PROFILE), 150);
        let closed = closed.expect("an anchor of the segment before closes with every cut");
        assert_eq!(closed.height(), first_open + offset);
        assert_eq!(
            closed.registered_blocks(),
            50,
            "the work is paid as registered"
        );
        assert_eq!(next.target(), carried_target);
        state = next;
        DaaControllerStateRecord::from_bytes(
            DaaControllerStateRecord::from_state(state).as_bytes(),
        )
        .unwrap();
    }

    // Anchor 200 matches the new segment's target rate.
    let (state, closed) = advance(state, (NEW_SEGMENT, NEW_PROFILE), 150);
    assert_eq!(closed.unwrap().height(), 200);
    assert_eq!(closed.unwrap().registered_blocks(), 150);
    assert_eq!(state.target(), carried_target);

    // The new segment lowers difficulty when block production falls short.
    let mut state = state;
    for _ in 0..REGISTRATION_WINDOW_HEIGHTS + 10 {
        (state, _) = advance(state, (NEW_SEGMENT, NEW_PROFILE), 60);
    }
    assert!(state.target() > carried_target);
}

#[test]
fn work_of_the_segment_before_is_refused_under_its_old_names() {
    let state = succeeded(before(200));
    let old = [ValidatedAnchorRegistration::new(
        200,
        OLD_SEGMENT,
        OLD_PROFILE,
        1,
    )];
    let usage = RegistrationBatchUsage {
        blocks: 1,
        encoded_bytes: 1,
        logical_mass: 1,
        authorizations: 1,
    };
    let queue = PostCutQueueUsage {
        blocks: 0,
        encoded_bytes: 0,
    };

    assert_eq!(
        state.apply_finalized_cut(FinalizedDaaCut::new(
            201,
            OLD_SEGMENT,
            OLD_PROFILE,
            usage,
            queue,
            &old
        )),
        Err(DaaControllerError::ControllerSegmentMismatch)
    );
    assert_eq!(
        state.apply_finalized_cut(FinalizedDaaCut::new(
            201,
            NEW_SEGMENT,
            NEW_PROFILE,
            usage,
            queue,
            &old
        )),
        Err(DaaControllerError::ControllerSegmentMismatch)
    );
    assert_eq!(
        state.remaining_anchor_registration_capacity_for_cut(201, 200),
        Ok(300)
    );
}

#[test]
fn a_chain_younger_than_one_window_keeps_all_its_anchors() {
    let before = before(40);
    let mut state = succeeded(before);
    assert_eq!(state.origin_anchor(), 40);
    assert_eq!(state.next_closed_anchor(), 0);
    DaaControllerStateRecord::from_bytes(DaaControllerStateRecord::from_state(state).as_bytes())
        .unwrap();

    for height in 41..REGISTRATION_WINDOW_HEIGHTS {
        let (next, closed) = advance(state, (NEW_SEGMENT, NEW_PROFILE), 0);
        assert_eq!(closed, None, "height {height}");
        state = next;
    }
    let (state, closed) = advance(state, (NEW_SEGMENT, NEW_PROFILE), 0);
    assert_eq!(closed.unwrap().height(), 0);
    assert_eq!(state.next_closed_anchor(), 1);
    DaaControllerStateRecord::from_bytes(DaaControllerStateRecord::from_state(state).as_bytes())
        .unwrap();
}
