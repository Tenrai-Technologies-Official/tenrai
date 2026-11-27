use super::*;
use crate::cut::queue::TestRegisteredWork;
use crate::{
    AdmissionCapacityProfile, AdmissionQueueLimits, DaaControllerState, DaaParameters,
    FinalizedDaaCut, MaximumSingleBlock, PostCutQueueUsage, QueueLimits, RegisteredWork, Target,
    ValidatedAnchorRegistration,
};
use crate::{REGISTRATION_PRIORITY_DOMAIN, collection_root};
use tenrai_primitives::sha384_domain_hash;

const TEST_DAA_SEGMENT_ID: Hash384 = Hash384([0x71; 48]);
const TEST_DAA_PROFILE_ID: Hash384 = Hash384([0x72; 48]);

fn descriptor(
    marker: u8,
    anchor_height: u64,
    registration_not_before: u64,
) -> AvailabilityDescriptor {
    AvailabilityDescriptor::new(
        Hash384([marker; 48]),
        Hash384([marker.wrapping_add(1); 48]),
        anchor_height,
        Hash384([marker.wrapping_add(2); 48]),
        registration_not_before,
        10,
        20,
        1,
    )
    .unwrap()
}

fn entry(
    marker: u8,
    anchor_height: u64,
    registration_not_before: u64,
    available_at_height: u64,
) -> AvailabilityQueueEntry {
    AvailabilityQueueEntry::new(
        descriptor(marker, anchor_height, registration_not_before),
        available_at_height,
    )
    .unwrap()
}

fn entry_with_resources(
    marker: u8,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
) -> AvailabilityQueueEntry {
    AvailabilityQueueEntry::new(
        AvailabilityDescriptor::new(
            Hash384([marker; 48]),
            Hash384([marker.wrapping_add(1); 48]),
            10,
            Hash384([marker.wrapping_add(2); 48]),
            0,
            encoded_bytes,
            logical_mass,
            authorizations,
        )
        .unwrap(),
        11,
    )
    .unwrap()
}

fn queue_limits() -> AvailabilityQueueLimits {
    AvailabilityQueueLimits {
        max_entries: 8,
        max_encoded_bytes: 100,
        max_logical_mass: 200,
        max_authorizations: 8,
    }
}

fn registration_limits() -> RegistrationBatchLimits {
    RegistrationBatchLimits {
        blocks: 2,
        encoded_bytes: 20,
        logical_mass: 40,
        authorizations: 2,
    }
}

fn registration_queue_limits() -> QueueLimits {
    QueueLimits {
        max_entries: 8,
        max_encoded_bytes: 100,
    }
}

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn daa_state(next_height: u64, registration_blocks: u32) -> DaaControllerState {
    let admission = AdmissionCapacityProfile::new(
        TEST_DAA_PROFILE_ID,
        RegistrationBatchLimits {
            blocks: registration_blocks,
            encoded_bytes: 100,
            logical_mass: 200,
            authorizations: 8,
        },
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
        TEST_DAA_SEGMENT_ID,
        0,
    )
    .unwrap();
    for height in 1..next_height {
        state = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                height,
                TEST_DAA_SEGMENT_ID,
                TEST_DAA_PROFILE_ID,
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

fn queued_entry(block_id: Hash384) -> QueueEntry {
    QueueEntry::new(
        RegisteredWork::test_registered(TestRegisteredWork {
            block_id,
            work_ref: Hash384([0x41; 48]),
            anchor_height: 10,
            registration_profile_id: Hash384([0x42; 48]),
            registration_height: 11,
            encoded_bytes: 10,
            logical_mass: 20,
            authorizations: 1,
        }),
        11,
    )
}

fn selection_context<'a>(
    height: u64,
    previous_cut_id: Hash384,
    anchors: &'a AvailabilityAnchors,
    daa: &'a DaaControllerState,
    retained_queue: &'a [QueueEntry],
) -> AvailabilitySelectionContext<'a> {
    AvailabilitySelectionContext {
        height,
        previous_cut_id,
        anchors,
        daa,
        retained_queue,
        registration_limits: registration_limits(),
        queue_limits: registration_queue_limits(),
    }
}

fn anchor_for(entry: AvailabilityQueueEntry, window: u64) -> AvailabilityAnchor {
    let descriptor = entry.descriptor();
    AvailabilityAnchor::new(
        descriptor.work_ref(),
        descriptor.anchor_height(),
        descriptor.registration_profile_id(),
        window,
    )
    .unwrap()
}

#[test]
fn descriptor_encoding_and_identity_bind_every_field() {
    let original = AvailabilityDescriptor::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        0x0102_0304_0506_0708,
        Hash384([3; 48]),
        0x1112_1314_1516_1718,
        30,
        40,
        5,
    )
    .unwrap();
    let encoded = original.encode();

    assert_eq!(encoded.len(), AVAILABILITY_DESCRIPTOR_BYTES);
    assert_eq!(&encoded[0..48], &[1; 48]);
    assert_eq!(&encoded[48..96], &[2; 48]);
    assert_eq!(&encoded[96..104], &0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(&encoded[104..152], &[3; 48]);
    assert_eq!(&encoded[152..160], &0x1112_1314_1516_1718_u64.to_be_bytes());
    assert_eq!(&encoded[160..168], &30_u64.to_be_bytes());
    assert_eq!(&encoded[168..176], &40_u64.to_be_bytes());
    assert_eq!(&encoded[176..180], &5_u32.to_be_bytes());
    assert_eq!(AvailabilityDescriptor::from_bytes(&encoded), Ok(original));

    for offset in [0, 48, 96, 104, 152, 160, 168, 176] {
        let mut changed = encoded;
        changed[offset] ^= 1;
        let changed = AvailabilityDescriptor::from_bytes(&changed).unwrap();
        assert_ne!(changed, original);
        assert_ne!(changed.id(), original.id());
    }
}

#[test]
fn descriptor_requires_fixed_width_and_nonempty_identity_fields() {
    let original = descriptor(1, 5, 0);
    let encoded = original.encode();
    assert_eq!(
        AvailabilityDescriptor::from_bytes(&encoded[..AVAILABILITY_DESCRIPTOR_BYTES - 1]),
        Err(AvailabilityDescriptorError::WrongLength)
    );

    assert_eq!(
        AvailabilityDescriptor::new(
            Hash384::ZERO,
            original.work_ref(),
            original.anchor_height(),
            original.registration_profile_id(),
            0,
            1,
            1,
            0,
        ),
        Err(AvailabilityDescriptorError::ZeroBlockId)
    );
    assert_eq!(
        AvailabilityDescriptor::new(
            original.block_id(),
            Hash384::ZERO,
            original.anchor_height(),
            original.registration_profile_id(),
            0,
            1,
            1,
            0,
        ),
        Err(AvailabilityDescriptorError::ZeroWorkReference)
    );
    assert_eq!(
        AvailabilityDescriptor::new(
            original.block_id(),
            original.work_ref(),
            original.anchor_height(),
            Hash384::ZERO,
            0,
            1,
            1,
            0,
        ),
        Err(AvailabilityDescriptorError::ZeroRegistrationProfile)
    );
}

#[test]
fn queue_entry_binds_the_certified_availability_height() {
    let original = entry(1, 5, 0, 6);
    let encoded = original.encode();
    assert_eq!(encoded.len(), AVAILABILITY_QUEUE_ENTRY_BYTES);
    assert_eq!(
        &encoded[..AVAILABILITY_DESCRIPTOR_BYTES],
        &original.descriptor().encode()
    );
    assert_eq!(
        &encoded[AVAILABILITY_DESCRIPTOR_BYTES..],
        &6_u64.to_be_bytes()
    );
    assert_eq!(AvailabilityQueueEntry::from_bytes(&encoded), Ok(original));
    assert_eq!(
        AvailabilityQueueEntry::from_bytes(&encoded[..AVAILABILITY_QUEUE_ENTRY_BYTES - 1]),
        Err(AvailabilityQueueEntryError::WrongLength)
    );
    assert_eq!(
        AvailabilityQueueEntry::new(original.descriptor(), 5),
        Err(AvailabilityQueueEntryError::AvailabilityBeforeAnchor)
    );

    let later = entry(1, 5, 0, 7);
    let original_queue = AvailabilityQueue::build(vec![original], queue_limits()).unwrap();
    let later_queue = AvailabilityQueue::build(vec![later], queue_limits()).unwrap();
    assert_ne!(original_queue.root().unwrap(), later_queue.root().unwrap());
}

#[test]
fn queue_normalizes_order_and_commits_exact_entries() {
    let first = entry(3, 5, 9, 6);
    let second = entry(1, 4, 0, 5);
    let third = entry(2, 5, 8, 6);
    let queue = AvailabilityQueue::build(vec![first, second, third], queue_limits()).unwrap();

    assert_eq!(queue.entries(), &[second, third, first]);
    let encoded = queue.encode();
    assert_eq!(
        AvailabilityQueue::from_bytes(&encoded, queue_limits()),
        Ok(queue.clone())
    );
    assert_eq!(
        AvailabilityQueue::load(&encoded, queue_limits(), queue.root().unwrap()),
        Ok(queue.clone())
    );

    let entries: Vec<_> = queue
        .entries()
        .iter()
        .copied()
        .map(AvailabilityQueueEntry::encode)
        .collect();
    let items: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();
    assert_eq!(
        queue.root().unwrap(),
        collection_root(AVAILABILITY_QUEUE_ROOT_DOMAIN, &items).unwrap()
    );
}

#[test]
fn queue_rejects_duplicates_noncanonical_input_and_each_bound() {
    let first = entry(1, 4, 0, 5);
    let second = entry(2, 5, 0, 6);
    assert_eq!(
        AvailabilityQueue::build(vec![first, first], queue_limits()),
        Err(AvailabilityQueueError::DuplicateBlock)
    );

    let noncanonical = [second.encode(), first.encode()].concat();
    assert_eq!(
        AvailabilityQueue::from_bytes(&noncanonical, queue_limits()),
        Err(AvailabilityQueueError::NonCanonicalOrder)
    );
    assert_eq!(
        AvailabilityQueue::from_bytes(&[first.encode(), first.encode()].concat(), queue_limits()),
        Err(AvailabilityQueueError::DuplicateBlock)
    );
    assert_eq!(
        AvailabilityQueue::build(
            vec![first, second],
            AvailabilityQueueLimits {
                max_entries: 1,
                ..queue_limits()
            },
        ),
        Err(AvailabilityQueueError::EntryLimit)
    );
    assert_eq!(
        AvailabilityQueue::build(
            vec![first, second],
            AvailabilityQueueLimits {
                max_encoded_bytes: 19,
                ..queue_limits()
            },
        ),
        Err(AvailabilityQueueError::EncodedBytesLimit)
    );
    assert_eq!(
        AvailabilityQueue::build(
            vec![first, second],
            AvailabilityQueueLimits {
                max_logical_mass: 39,
                ..queue_limits()
            },
        ),
        Err(AvailabilityQueueError::LogicalMassLimit)
    );
    assert_eq!(
        AvailabilityQueue::build(
            vec![first, second],
            AvailabilityQueueLimits {
                max_authorizations: 1,
                ..queue_limits()
            },
        ),
        Err(AvailabilityQueueError::AuthorizationLimit)
    );
}

#[test]
fn candidates_are_derived_from_finalized_anchors_and_current_height() {
    let ready = entry(3, 10, 12, 11);
    let delayed = entry(1, 10, 13, 11);
    let expired = entry(2, 7, 0, 8);
    let queue = AvailabilityQueue::build(vec![ready, delayed, expired], queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(ready, 3),
        anchor_for(delayed, 3),
        anchor_for(expired, 3),
    ])
    .unwrap();

    let daa = daa_state(12, 2);
    let selection = queue
        .select_registration_candidates(selection_context(
            12,
            Hash384([9; 48]),
            &anchors,
            &daa,
            &[],
        ))
        .unwrap();
    assert_eq!(selection.candidates(), &[ready]);
    assert_eq!(
        selection.retired_block_ids(),
        &[expired.descriptor().block_id()]
    );
    assert_eq!(
        selection.usage(),
        RegistrationBatchUsage {
            blocks: 1,
            encoded_bytes: 10,
            logical_mass: 20,
            authorizations: 1,
        }
    );
}

#[test]
fn selection_uses_registration_priority_instead_of_storage_order() {
    let entries = vec![
        entry(1, 10, 0, 11),
        entry(2, 10, 0, 11),
        entry(3, 10, 0, 11),
    ];
    let previous_cut_id = Hash384([9; 48]);
    let queue = AvailabilityQueue::build(entries.clone(), queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(entries[0], 3),
        anchor_for(entries[1], 3),
        anchor_for(entries[2], 3),
    ])
    .unwrap();

    let mut expected = entries;
    expected.sort_unstable_by_key(|entry| registration_key(*entry, previous_cut_id));
    assert_ne!(queue.entries(), expected.as_slice());

    let daa = daa_state(12, 2);
    let selection = queue
        .select_registration_candidates(AvailabilitySelectionContext {
            registration_limits: RegistrationBatchLimits {
                blocks: 1,
                ..registration_limits()
            },
            ..selection_context(12, previous_cut_id, &anchors, &daa, &[])
        })
        .unwrap();
    assert_eq!(selection.candidates(), &expected[..1]);
}

#[test]
fn saturated_selection_is_independent_of_availability_arrival_order() {
    let previous_cut_id = Hash384([0x39; 48]);
    let entries = [
        entry_with_resources(1, 10, 20, 1),
        entry_with_resources(2, 10, 20, 1),
        entry_with_resources(3, 10, 20, 1),
        entry_with_resources(4, 10, 20, 1),
    ];
    let anchors = AvailabilityAnchors::new(
        entries
            .iter()
            .copied()
            .map(|entry| anchor_for(entry, 3))
            .collect(),
    )
    .unwrap();
    let daa = daa_state(12, 2);
    let forward = AvailabilityQueue::build(entries.to_vec(), queue_limits()).unwrap();
    let reverse =
        AvailabilityQueue::build(entries.iter().copied().rev().collect(), queue_limits()).unwrap();
    let context = |queue: &AvailabilityQueue| {
        queue
            .select_registration_candidates(selection_context(
                12,
                previous_cut_id,
                &anchors,
                &daa,
                &[],
            ))
            .unwrap()
    };

    let forward = context(&forward);
    let reverse = context(&reverse);
    let mut expected = entries.to_vec();
    expected.sort_unstable_by_key(|entry| registration_key(*entry, previous_cut_id));

    assert_eq!(forward, reverse);
    assert_eq!(forward.candidates(), &expected[..2]);
}

#[test]
fn selection_can_skip_a_large_candidate_and_fit_a_later_smaller_one() {
    let previous_cut_id = Hash384([9; 48]);
    let mut markers = [1_u8, 2, 3];
    markers.sort_unstable_by_key(|marker| {
        registration_key(entry(*marker, 10, 0, 11), previous_cut_id)
    });
    let first = entry_with_resources(markers[0], 12, 12, 1);
    let second = entry_with_resources(markers[1], 12, 12, 1);
    let third = entry_with_resources(markers[2], 8, 8, 1);
    let queue = AvailabilityQueue::build(vec![third, second, first], queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(first, 3),
        anchor_for(second, 3),
        anchor_for(third, 3),
    ])
    .unwrap();

    let daa = daa_state(12, 2);
    let selection = queue
        .select_registration_candidates(AvailabilitySelectionContext {
            registration_limits: RegistrationBatchLimits {
                blocks: 3,
                encoded_bytes: 20,
                logical_mass: 20,
                authorizations: 3,
            },
            ..selection_context(12, previous_cut_id, &anchors, &daa, &[])
        })
        .unwrap();
    assert_eq!(selection.candidates(), &[first, third]);
}

#[test]
fn availability_requires_one_finalized_cut_before_registration() {
    let entry = entry(1, 10, 0, 11);
    let queue = AvailabilityQueue::build(vec![entry], queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(entry, 3)]).unwrap();
    let early_daa = daa_state(11, 2);

    assert!(
        queue
            .select_registration_candidates(selection_context(
                11,
                Hash384([9; 48]),
                &anchors,
                &early_daa,
                &[],
            ))
            .unwrap()
            .candidates()
            .is_empty()
    );
    let ready_daa = daa_state(12, 2);
    assert_eq!(
        queue
            .select_registration_candidates(selection_context(
                12,
                Hash384([9; 48]),
                &anchors,
                &ready_daa,
                &[],
            ))
            .unwrap()
            .candidates(),
        &[entry]
    );
}

#[test]
fn selection_rejects_unknown_mismatched_and_unregistrable_entries() {
    let entry = entry(1, 10, 0, 11);
    let queue = AvailabilityQueue::build(vec![entry], queue_limits()).unwrap();
    let daa = daa_state(12, 2);
    assert_eq!(
        queue.select_registration_candidates(selection_context(
            12,
            Hash384([9; 48]),
            &AvailabilityAnchors::new(Vec::new()).unwrap(),
            &daa,
            &[],
        )),
        Err(AvailabilitySelectionError::UnknownAnchor)
    );

    let mismatched = AvailabilityAnchor::new(
        entry.descriptor().work_ref(),
        entry.descriptor().anchor_height() + 1,
        entry.descriptor().registration_profile_id(),
        3,
    )
    .unwrap();
    assert_eq!(
        queue.select_registration_candidates(selection_context(
            12,
            Hash384([9; 48]),
            &AvailabilityAnchors::new(vec![mismatched]).unwrap(),
            &daa,
            &[],
        )),
        Err(AvailabilitySelectionError::AnchorMismatch)
    );
    let anchors = AvailabilityAnchors::new(vec![anchor_for(entry, 3)]).unwrap();
    let selection = queue
        .select_registration_candidates(AvailabilitySelectionContext {
            registration_limits: RegistrationBatchLimits {
                encoded_bytes: 9,
                ..registration_limits()
            },
            ..selection_context(12, Hash384([9; 48]), &anchors, &daa, &[])
        })
        .unwrap();
    assert!(selection.candidates().is_empty());
    assert_eq!(
        selection.retired_block_ids(),
        &[entry.descriptor().block_id()]
    );
}

#[test]
fn impossible_and_already_queued_tickets_retire_without_stalling_the_prefix() {
    let ready = entry(1, 10, 0, 11);
    let available_at_window_end = entry(2, 10, 0, 13);
    let valid_after_window = entry(3, 10, 14, 11);
    let already_queued = entry(4, 10, 0, 11);
    let queue = AvailabilityQueue::build(
        vec![
            ready,
            available_at_window_end,
            valid_after_window,
            already_queued,
        ],
        queue_limits(),
    )
    .unwrap();
    let anchors = AvailabilityAnchors::new(vec![
        anchor_for(ready, 3),
        anchor_for(available_at_window_end, 3),
        anchor_for(valid_after_window, 3),
        anchor_for(already_queued, 3),
    ])
    .unwrap();
    let daa = daa_state(12, 2);
    let retained = [queued_entry(already_queued.descriptor().block_id())];

    let selection = queue
        .select_registration_candidates(selection_context(
            12,
            Hash384([9; 48]),
            &anchors,
            &daa,
            &retained,
        ))
        .unwrap();

    assert_eq!(selection.candidates(), &[ready]);
    assert_eq!(
        selection.retired_block_ids(),
        &[
            available_at_window_end.descriptor().block_id(),
            valid_after_window.descriptor().block_id(),
            already_queued.descriptor().block_id(),
        ]
    );
}

#[test]
fn a_saturated_anchor_retires_later_availability_tickets() {
    let entry = entry(1, 0, 0, 1);
    let queue = AvailabilityQueue::build(vec![entry], queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(entry, 3)]).unwrap();
    let registered = [ValidatedAnchorRegistration::new(
        0,
        TEST_DAA_SEGMENT_ID,
        TEST_DAA_PROFILE_ID,
        1,
    )];
    let daa = daa_state(1, 1)
        .apply_finalized_cut(FinalizedDaaCut::new(
            1,
            TEST_DAA_SEGMENT_ID,
            TEST_DAA_PROFILE_ID,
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
            &registered,
        ))
        .unwrap()
        .0;

    let selection = queue
        .select_registration_candidates(selection_context(2, Hash384([9; 48]), &anchors, &daa, &[]))
        .unwrap();
    assert!(selection.candidates().is_empty());
    assert_eq!(
        selection.retired_block_ids(),
        &[entry.descriptor().block_id()]
    );
}

#[test]
fn a_full_retained_queue_defers_without_retiring_a_ticket() {
    let entry = entry(1, 10, 0, 11);
    let queue = AvailabilityQueue::build(vec![entry], queue_limits()).unwrap();
    let anchors = AvailabilityAnchors::new(vec![anchor_for(entry, 3)]).unwrap();
    let daa = daa_state(12, 2);
    let retained = [queued_entry(Hash384([0x55; 48]))];

    let selection = queue
        .select_registration_candidates(AvailabilitySelectionContext {
            queue_limits: QueueLimits {
                max_entries: 1,
                max_encoded_bytes: 100,
            },
            ..selection_context(12, Hash384([9; 48]), &anchors, &daa, &retained)
        })
        .unwrap();
    assert!(selection.candidates().is_empty());
    assert!(selection.retired_block_ids().is_empty());
}

fn registration_key(
    entry: AvailabilityQueueEntry,
    previous_cut_id: Hash384,
) -> (u64, Hash384, Hash384) {
    let descriptor = entry.descriptor();
    (
        descriptor.anchor_height(),
        sha384_domain_hash(
            REGISTRATION_PRIORITY_DOMAIN,
            &[previous_cut_id.as_bytes(), descriptor.block_id().as_bytes()],
        ),
        descriptor.block_id(),
    )
}
