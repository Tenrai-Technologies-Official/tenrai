use super::*;
use crate::cut::queue::{TestVerifiedWork, registration_priority};
use crate::{
    AdmissionCapacityProfile, AdmissionQueueLimits, AvailabilityAnchor, AvailabilityAnchors,
    DaaControllerState, DaaParameters, FinalizedDaaCut, MaximumSingleBlock, PostCutQueueUsage,
    QueueLimits, RegistrationBatchLimits, RegistrationBatchUsage, Target,
};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;

const SEGMENT_ID: Hash384 = Hash384([0x61; 48]);
const PROFILE_ID: Hash384 = Hash384([0x62; 48]);

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn registration_limits() -> RegistrationBatchLimits {
    RegistrationBatchLimits {
        blocks: 2,
        encoded_bytes: 100,
        logical_mass: 200,
        authorizations: 8,
    }
}

fn queue_limits() -> QueueLimits {
    QueueLimits {
        max_entries: 8,
        max_encoded_bytes: 100,
    }
}

fn availability_limits() -> AvailabilityQueueLimits {
    AvailabilityQueueLimits {
        max_entries: 8,
        max_encoded_bytes: 100,
        max_logical_mass: 200,
        max_authorizations: 8,
    }
}

fn batch_limits() -> AvailabilityBatchLimits {
    AvailabilityBatchLimits {
        max_entries: 2,
        max_encoded_bytes: 100,
        max_logical_mass: 200,
        max_authorizations: 8,
    }
}

fn daa_state_with_registration_limits(
    next_height: u64,
    limits: RegistrationBatchLimits,
) -> DaaControllerState {
    let admission = AdmissionCapacityProfile::new(
        PROFILE_ID,
        limits,
        AdmissionQueueLimits {
            blocks: 8,
            encoded_bytes: 100,
        },
        MaximumSingleBlock {
            encoded_bytes: 10,
            logical_mass: 20,
            authorizations: 1,
        },
    )
    .unwrap();
    let mut state = DaaControllerState::new(
        DaaParameters::new(target(1_000), target(8_000), 125, 2, 22_500).unwrap(),
        admission,
        SEGMENT_ID,
        0,
    )
    .unwrap();
    for height in 1..next_height {
        state = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                height,
                SEGMENT_ID,
                PROFILE_ID,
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
            .unwrap()
            .0;
    }
    state
}

fn daa_state(next_height: u64) -> DaaControllerState {
    daa_state_with_registration_limits(next_height, registration_limits())
}

fn verified(marker: u8, valid_from_height: Option<u64>) -> VerifiedWork {
    VerifiedWork::test_verified(TestVerifiedWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([marker.wrapping_add(1); 48]),
        anchor_height: 0,
        registration_profile_id: PROFILE_ID,
        registration_not_before: valid_from_height.map(|height| (height, Hash384([marker; 48]))),
        encoded_bytes: 10,
        logical_mass: 20,
        authorizations: 1,
    })
}

fn verified_at(marker: u8, anchor_height: u64) -> VerifiedWork {
    VerifiedWork::test_verified(TestVerifiedWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([marker.wrapping_add(1); 48]),
        anchor_height,
        registration_profile_id: PROFILE_ID,
        registration_not_before: None,
        encoded_bytes: 10,
        logical_mass: 20,
        authorizations: 1,
    })
}

fn verified_with_resources(marker: u8, anchor_height: u64, encoded_bytes: u64) -> VerifiedWork {
    VerifiedWork::test_verified(TestVerifiedWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([marker.wrapping_add(64); 48]),
        anchor_height,
        registration_profile_id: PROFILE_ID,
        registration_not_before: None,
        encoded_bytes,
        logical_mass: encoded_bytes,
        authorizations: 1,
    })
}

fn anchor_for(work: VerifiedWork) -> AvailabilityAnchor {
    AvailabilityAnchor::new(
        work.work_ref(),
        work.anchor_height(),
        work.registration_profile_id(),
        3,
    )
    .unwrap()
}

fn anchor_for_window(work: VerifiedWork, registration_window_heights: u64) -> AvailabilityAnchor {
    AvailabilityAnchor::new(
        work.work_ref(),
        work.anchor_height(),
        work.registration_profile_id(),
        registration_window_heights,
    )
    .unwrap()
}

fn context<'a>(
    height: u64,
    anchors: &'a AvailabilityAnchors,
    daa: &'a DaaControllerState,
) -> AvailabilitySelectionContext<'a> {
    AvailabilitySelectionContext {
        height,
        previous_cut_id: Hash384([0x73; 48]),
        anchors,
        daa,
        retained_queue: &[],
        registration_limits: registration_limits(),
        queue_limits: queue_limits(),
    }
}

fn entry(work: VerifiedWork, available_at_height: u64) -> AvailabilityQueueEntry {
    AvailabilityQueueEntry::new(
        AvailabilityDescriptor::from_verified(work).unwrap(),
        available_at_height,
    )
    .unwrap()
}

fn block_ids(entries: &[AvailabilityQueueEntry]) -> BTreeSet<Hash384> {
    entries
        .iter()
        .map(|entry| entry.descriptor().block_id())
        .collect()
}

#[test]
fn transition_binds_the_current_cut_height_and_registers_what_it_admits() {
    let queued = verified(1, None);
    let incoming = verified(2, None);
    let queued_entry = entry(queued, 1);
    let previous = AvailabilityQueue::build(vec![queued_entry], availability_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(queued), anchor_for(incoming)]).unwrap();
    let daa = daa_state(2);

    let transition = AvailabilityTransition::build(
        &previous,
        context(2, &anchors, &daa),
        vec![incoming],
        availability_limits(),
        batch_limits(),
    )
    .unwrap();

    assert_eq!(transition.admitted(), &[entry(incoming, 2)]);
    assert_eq!(
        block_ids(transition.selected()),
        block_ids(&[queued_entry, entry(incoming, 2)]),
        "work certified at this height is registered in its own cut"
    );
    assert!(transition.retired_block_ids().is_empty());
    assert!(
        transition.post_queue().entries().is_empty(),
        "registered work does not remain available"
    );
}

#[test]
fn admitted_work_that_does_not_fit_stays_queued_and_is_never_retired() {
    let queued = [verified(1, None), verified(2, None)];
    let incoming = [verified_at(3, 1), verified_at(4, 1)];
    let previous = AvailabilityQueue::build(
        queued.iter().map(|work| entry(*work, 1)).collect(),
        availability_limits(),
    )
    .unwrap();
    let anchors = AvailabilityAnchors::new(
        queued
            .iter()
            .chain(&incoming)
            .map(|work| anchor_for(*work))
            .collect(),
    )
    .unwrap();
    let daa = daa_state(2);

    let transition = AvailabilityTransition::build(
        &previous,
        context(2, &anchors, &daa),
        incoming.to_vec(),
        availability_limits(),
        batch_limits(),
    )
    .unwrap();

    assert_eq!(
        block_ids(transition.selected()),
        block_ids(previous.entries()),
        "older anchors come first and fill the registration batch"
    );
    assert!(transition.retired_block_ids().is_empty());
    assert_eq!(
        block_ids(transition.post_queue().entries()),
        block_ids(transition.admitted()),
        "admitted work that does not fit waits for the next cut"
    );
}

#[test]
fn a_full_queue_makes_a_proposal_admit_only_what_fits() {
    let waiting: Vec<_> = (1..=7).map(|marker| verified(marker, Some(3))).collect();
    let incoming = [verified(8, Some(3)), verified(9, Some(3))];
    let previous = AvailabilityQueue::build(
        waiting.iter().map(|work| entry(*work, 1)).collect(),
        availability_limits(),
    )
    .unwrap();
    let anchors = AvailabilityAnchors::new(
        waiting
            .iter()
            .chain(&incoming)
            .map(|work| anchor_for(*work))
            .collect(),
    )
    .unwrap();
    let daa = daa_state(2);

    assert_eq!(
        AvailabilityTransition::build(
            &previous,
            context(2, &anchors, &daa),
            incoming.to_vec(),
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::Queue(
            AvailabilityQueueError::EntryLimit
        ))
    );
    let (transition, kept) = AvailabilityTransition::build_fitting(
        &previous,
        context(2, &anchors, &daa),
        &incoming,
        availability_limits(),
        batch_limits(),
    )
    .unwrap();
    assert_eq!(kept, 1);
    assert_eq!(transition.admitted(), &[entry(incoming[0], 2)]);
    assert_eq!(
        transition.post_queue().entries().len(),
        availability_limits().max_entries as usize
    );
}

#[test]
fn fitting_admission_checks_every_prefix_when_queue_use_is_nonmonotonic() {
    let height = 4;
    let previous_cut_id = Hash384([0x74; 48]);
    let mut markers = (1_u8..=32).collect::<Vec<_>>();
    markers.sort_unstable_by_key(|marker| {
        registration_priority(previous_cut_id, Hash384([*marker; 48]))
    });
    let [
        incoming_priority,
        selected_priority,
        waiting_first,
        waiting_second,
        ..,
    ] = markers.as_slice()
    else {
        unreachable!("the deterministic priority pool has four entries");
    };

    let selected = verified_with_resources(*selected_priority, 1, 100);
    let waiting_first = verified_with_resources(*waiting_first, 1, 40);
    let waiting_second = verified_with_resources(*waiting_second, 1, 40);
    let incoming = verified_with_resources(*incoming_priority, 1, 1);
    let deferred_first = verified_with_resources(40, 2, 20);
    let deferred_second = verified_with_resources(41, 2, 20);
    let deferred_third = verified_with_resources(42, 2, 20);
    let previous = AvailabilityQueue::build(
        vec![
            entry(selected, 2),
            entry(waiting_first, 2),
            entry(waiting_second, 2),
        ],
        AvailabilityQueueLimits {
            max_entries: 3,
            max_encoded_bytes: 180,
            max_logical_mass: 180,
            max_authorizations: 6,
        },
    )
    .unwrap();
    let all = [deferred_first, deferred_second, incoming, deferred_third];
    let anchors = AvailabilityAnchors::new(
        [selected, waiting_first, waiting_second]
            .into_iter()
            .chain(all)
            .map(|work| anchor_for_window(work, 5))
            .collect(),
    )
    .unwrap();
    let registration_limits = RegistrationBatchLimits {
        blocks: 3,
        encoded_bytes: 100,
        logical_mass: 100,
        authorizations: 4,
    };
    let daa = daa_state_with_registration_limits(height, registration_limits);
    let context = AvailabilitySelectionContext {
        height,
        previous_cut_id,
        anchors: &anchors,
        daa: &daa,
        retained_queue: &[],
        registration_limits,
        queue_limits: QueueLimits {
            max_entries: 8,
            max_encoded_bytes: 800,
        },
    };
    let queue_limits = AvailabilityQueueLimits {
        max_entries: 3,
        max_encoded_bytes: 180,
        max_logical_mass: 180,
        max_authorizations: 6,
    };
    let batch_limits = AvailabilityBatchLimits {
        max_entries: 4,
        max_encoded_bytes: 100,
        max_logical_mass: 100,
        max_authorizations: 4,
    };
    let attempts = (0..=all.len())
        .map(|count| {
            AvailabilityTransition::build(
                &previous,
                context,
                all[..count].to_vec(),
                queue_limits,
                batch_limits,
            )
        })
        .collect::<Vec<_>>();

    assert!(attempts[0].is_ok());
    assert!(attempts[1].is_ok());
    assert!(matches!(
        attempts[2].as_ref(),
        Err(AvailabilityTransitionError::Queue(
            AvailabilityQueueError::EntryLimit
        ))
    ));
    assert!(attempts[3].is_ok());
    assert!(matches!(
        attempts[4].as_ref(),
        Err(AvailabilityTransitionError::Queue(
            AvailabilityQueueError::EntryLimit
        ))
    ));

    let (expected_count, expected) = attempts
        .iter()
        .enumerate()
        .rev()
        .find_map(|(count, attempt)| attempt.as_ref().ok().map(|transition| (count, transition)))
        .unwrap();
    let (actual, kept) =
        AvailabilityTransition::build_fitting(&previous, context, &all, queue_limits, batch_limits)
            .unwrap();

    assert_eq!(kept, expected_count);
    assert_eq!(&actual, expected);
    assert_eq!(kept, 3);
}

#[test]
fn a_selection_refuses_admitted_work_of_another_height_or_already_queued() {
    let queued = verified(1, None);
    let incoming = verified(2, None);
    let previous = AvailabilityQueue::build(vec![entry(queued, 1)], availability_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(queued), anchor_for(incoming)]).unwrap();
    let daa = daa_state(2);

    assert_eq!(
        previous
            .select_registration_candidates_with(&[entry(incoming, 1)], context(2, &anchors, &daa)),
        Err(AvailabilitySelectionError::AdmittedHeight)
    );
    assert_eq!(
        previous
            .select_registration_candidates_with(&[entry(queued, 2)], context(2, &anchors, &daa)),
        Err(AvailabilitySelectionError::AdmittedTwice)
    );
}

#[test]
fn transition_rejects_work_without_a_remaining_registration_height() {
    let late = verified(3, Some(4));
    let anchors = AvailabilityAnchors::new(vec![anchor_for(late)]).unwrap();
    let daa = daa_state(1);

    assert_eq!(
        AvailabilityTransition::build(
            &AvailabilityQueue::default(),
            context(1, &anchors, &daa),
            vec![late],
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::TransactionValidityAfterWindow)
    );
}

#[test]
fn transition_rejects_duplicate_work_before_committing_the_queue() {
    let work = verified(4, None);
    let anchors = AvailabilityAnchors::new(vec![anchor_for(work)]).unwrap();
    let daa = daa_state(1);

    assert_eq!(
        AvailabilityTransition::build(
            &AvailabilityQueue::default(),
            context(1, &anchors, &daa),
            vec![work, work],
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::DuplicateBlock)
    );
}

#[test]
fn transition_rejects_an_entry_from_another_availability_height() {
    let work = verified(5, None);
    let descriptor = AvailabilityDescriptor::from_verified(work).unwrap();
    let entry = AvailabilityQueueEntry::new(descriptor, 2).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(work)]).unwrap();
    let daa = daa_state(1);

    assert_eq!(
        AvailabilityTransition::from_entries(
            &AvailabilityQueue::default(),
            context(1, &anchors, &daa),
            vec![entry],
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::AvailabilityHeight)
    );
}

#[test]
fn transition_rejects_new_work_when_selected_work_exhausts_its_anchor() {
    let selected_first = verified(7, None);
    let selected_second = verified(8, None);
    let incoming = verified(9, None);
    let previous = AvailabilityQueue::build(
        vec![
            AvailabilityQueueEntry::new(
                AvailabilityDescriptor::from_verified(selected_first).unwrap(),
                1,
            )
            .unwrap(),
            AvailabilityQueueEntry::new(
                AvailabilityDescriptor::from_verified(selected_second).unwrap(),
                1,
            )
            .unwrap(),
        ],
        availability_limits(),
    )
    .unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(selected_first),
        anchor_for(selected_second),
        anchor_for(incoming),
    ])
    .unwrap();
    let daa = daa_state(2);

    assert_eq!(
        previous
            .select_registration_candidates(context(2, &anchors, &daa))
            .unwrap()
            .candidates()
            .len(),
        2
    );
    assert_eq!(
        AvailabilityTransition::build(
            &previous,
            context(2, &anchors, &daa),
            vec![incoming],
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::AnchorSaturated)
    );
}

#[test]
fn transition_rejects_the_full_admission_set_when_capacity_runs_out() {
    let selected = verified(10, None);
    let incoming_first = verified(11, None);
    let incoming_second = verified(12, None);
    let selected_entry =
        AvailabilityQueueEntry::new(AvailabilityDescriptor::from_verified(selected).unwrap(), 1)
            .unwrap();
    let previous = AvailabilityQueue::build(vec![selected_entry], availability_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(selected),
        anchor_for(incoming_first),
        anchor_for(incoming_second),
    ])
    .unwrap();
    let daa = daa_state(2);
    let restricted_context = AvailabilitySelectionContext {
        registration_limits: RegistrationBatchLimits {
            blocks: 1,
            ..registration_limits()
        },
        ..context(2, &anchors, &daa)
    };

    assert_eq!(
        AvailabilityTransition::build(
            &previous,
            restricted_context,
            vec![incoming_first, incoming_second],
            availability_limits(),
            batch_limits(),
        ),
        Err(AvailabilityTransitionError::AnchorSaturated)
    );
}

#[test]
fn availability_admissions_are_canonical_across_arrival_order() {
    let first = verified(31, None);
    let second = verified(32, None);
    let anchors = AvailabilityAnchors::new(vec![anchor_for(first), anchor_for(second)]).unwrap();
    let daa = daa_state(1);
    let context = context(1, &anchors, &daa);

    let forward = AvailabilityTransition::build(
        &AvailabilityQueue::default(),
        context,
        vec![first, second],
        availability_limits(),
        batch_limits(),
    )
    .unwrap();
    let reverse = AvailabilityTransition::build(
        &AvailabilityQueue::default(),
        context,
        vec![second, first],
        availability_limits(),
        batch_limits(),
    )
    .unwrap();

    assert_eq!(forward, reverse);
    assert_eq!(
        forward
            .admitted()
            .iter()
            .map(|entry| entry.descriptor().block_id())
            .collect::<Vec<_>>(),
        vec![first.block_id(), second.block_id()]
    );
}

#[test]
fn availability_admission_fails_before_queue_commit_when_its_batch_cap_is_exceeded() {
    let first = verified(41, None);
    let second = verified(42, None);
    let anchors = AvailabilityAnchors::new(vec![anchor_for(first), anchor_for(second)]).unwrap();
    let daa = daa_state(1);
    let restrictive = AvailabilityBatchLimits {
        max_entries: 1,
        ..batch_limits()
    };

    assert_eq!(
        AvailabilityTransition::build(
            &AvailabilityQueue::default(),
            context(1, &anchors, &daa),
            vec![first, second],
            availability_limits(),
            restrictive,
        ),
        Err(AvailabilityTransitionError::BatchLimit)
    );
}

#[test]
fn transition_rejects_a_different_predecessor_queue() {
    let selected = verified(6, None);
    let selected_descriptor = AvailabilityDescriptor::from_verified(selected).unwrap();
    let selected_entry = AvailabilityQueueEntry::new(selected_descriptor, 1).unwrap();
    let previous = AvailabilityQueue::build(vec![selected_entry], availability_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(selected)]).unwrap();
    let daa = daa_state(2);
    let transition = AvailabilityTransition::from_entries(
        &previous,
        context(2, &anchors, &daa),
        Vec::new(),
        availability_limits(),
        batch_limits(),
    )
    .unwrap();

    assert_eq!(
        transition.predecessor_queue_root(),
        previous.root().unwrap()
    );
    assert!(transition.verify_predecessor_queue(&previous).is_ok());
    assert_eq!(
        transition.verify_predecessor_queue(&AvailabilityQueue::default()),
        Err(AvailabilityTransitionError::PredecessorQueueMismatch)
    );
}
