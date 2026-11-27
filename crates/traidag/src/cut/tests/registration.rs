use super::*;
use crate::cut::queue::TestRegisteredWork;

fn limits() -> RegistrationBatchLimits {
    RegistrationBatchLimits {
        blocks: 4,
        encoded_bytes: 100,
        logical_mass: 200,
        authorizations: 8,
    }
}

fn registered(marker: u8, anchor_height: u64, registration_height: u64) -> RegisteredWork {
    registered_with_bytes(marker, anchor_height, registration_height, 10)
}

fn registered_with_bytes(
    marker: u8,
    anchor_height: u64,
    registration_height: u64,
    encoded_bytes: u64,
) -> RegisteredWork {
    RegisteredWork::test_registered(TestRegisteredWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([marker.wrapping_add(1); 48]),
        anchor_height,
        registration_profile_id: Hash384([marker.wrapping_add(2); 48]),
        registration_height,
        encoded_bytes,
        logical_mass: 20,
        authorizations: 1,
    })
}

#[test]
fn build_normalizes_the_queue_append_order() {
    let previous_cut_id = Hash384([7; 48]);
    let batch = RegistrationBatch::build(
        11,
        previous_cut_id,
        vec![
            registered(3, 2, 11),
            registered(1, 1, 11),
            registered(2, 1, 11),
        ],
        limits(),
    )
    .unwrap();

    let mut expected = vec![
        registered(1, 1, 11),
        registered(2, 1, 11),
        registered(3, 2, 11),
    ];
    expected.sort_unstable_by_key(|registration| registration_key(*registration, previous_cut_id));

    assert_eq!(batch.registrations(), expected.as_slice());
    assert_eq!(
        batch.usage(),
        RegistrationBatchUsage {
            blocks: 3,
            encoded_bytes: 30,
            logical_mass: 60,
            authorizations: 3,
        }
    );
}

#[test]
fn validation_requires_the_canonical_order() {
    let previous_cut_id = Hash384([7; 48]);
    let batch = RegistrationBatch::build(
        11,
        previous_cut_id,
        vec![registered(1, 1, 11), registered(2, 2, 11)],
        limits(),
    )
    .unwrap();
    assert_eq!(
        RegistrationBatch::validate(
            11,
            previous_cut_id,
            batch.registrations().to_vec(),
            limits(),
            batch.root().unwrap(),
        ),
        Ok(batch.clone())
    );
    let mut reordered = batch.registrations().to_vec();
    reordered.reverse();

    assert_eq!(
        RegistrationBatch::validate(
            11,
            previous_cut_id,
            reordered,
            limits(),
            batch.root().unwrap(),
        ),
        Err(RegistrationBatchError::NonCanonicalOrder)
    );
}

#[test]
fn duplicate_block_ids_are_rejected_before_commitment() {
    assert_eq!(
        RegistrationBatch::build(
            11,
            Hash384([7; 48]),
            vec![registered(1, 1, 11), registered(1, 2, 11)],
            limits(),
        ),
        Err(RegistrationBatchError::DuplicateBlock)
    );
}

#[test]
fn root_binds_the_canonical_registration_entries() {
    let batch =
        RegistrationBatch::build(11, Hash384([7; 48]), vec![registered(1, 1, 11)], limits())
            .unwrap();
    let root = batch.root().unwrap();
    let mut tampered = root;
    tampered.0[0] ^= 1;

    assert_eq!(batch.verify_root(root), Ok(()));
    assert_eq!(
        batch.verify_root(tampered),
        Err(RegistrationBatchError::RootMismatch)
    );
    assert_ne!(
        root,
        RegistrationBatch::build(
            11,
            Hash384([7; 48]),
            vec![registered_with_bytes(1, 1, 11, 11)],
            limits(),
        )
        .unwrap()
        .root()
        .unwrap()
    );
}

#[test]
fn registration_height_is_checked_and_committed_in_each_entry() {
    let previous_cut_id = Hash384([7; 48]);
    let at_eleven =
        RegistrationBatch::build(11, previous_cut_id, vec![registered(1, 1, 11)], limits())
            .unwrap();
    let at_twelve =
        RegistrationBatch::build(12, previous_cut_id, vec![registered(1, 1, 12)], limits())
            .unwrap();

    assert_eq!(at_eleven.height(), 11);
    assert_eq!(at_twelve.height(), 12);
    assert_ne!(at_eleven.root().unwrap(), at_twelve.root().unwrap());
    assert_eq!(
        RegistrationBatch::build(12, previous_cut_id, vec![registered(1, 1, 11)], limits(),),
        Err(RegistrationBatchError::RegistrationHeightMismatch)
    );
}

#[test]
fn root_uses_the_specified_collection_domain_and_entry_layout() {
    let batch = RegistrationBatch::build(
        0x0102_0304_0506_0708,
        Hash384([7; 48]),
        vec![registered(1, 1, 0x0102_0304_0506_0708)],
        limits(),
    )
    .unwrap();
    let entries = batch.entry_encodings();
    let references: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].len(), REGISTRATION_BATCH_ENTRY_BYTES);
    assert_eq!(&entries[0][0..48], &[1; 48]);
    assert_eq!(
        batch.root().unwrap(),
        crate::collection_root(REGISTRATION_COLLECTION_DOMAIN, &references).unwrap()
    );
    assert_ne!(
        batch.root().unwrap(),
        crate::collection_root(crate::QUEUE_ROOT_DOMAIN, &references).unwrap()
    );
}

#[test]
fn resource_limits_are_checked_from_derived_totals() {
    assert_eq!(
        RegistrationBatch::build(
            11,
            Hash384([7; 48]),
            vec![registered(1, 1, 11), registered(2, 2, 11)],
            RegistrationBatchLimits {
                blocks: 1,
                ..limits()
            },
        ),
        Err(RegistrationBatchError::ResourceLimit)
    );
}
