use super::*;
use tenrai_primitives::SpendLock;
use tenrai_traidag::{AvailabilityQueueEntry, ParentSet};

#[test]
fn a_re_admission_keeps_one_raw_work_archive() {
    let profile = crate::rocks::epoch_snapshot_tests::profile();
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        Hash384([31; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([32; 40]).unwrap(),
        [33; 32],
        [34; 32],
    )
    .unwrap();
    let first = available_work(&profile, &header, &body, 1);
    let later = available_work(&profile, &header, &body, 2);
    assert_ne!(first.entry(), later.entry());
    assert_eq!(first.block_id(), later.block_id());

    let first_archive = AvailabilityHistoryRecord::new(&first).encode();
    assert!(AvailabilityHistoryRecord::matches_encoded(&first_archive, &later).unwrap());
    let twice = AvailabilityHistoryRecord::increment_encoded(&first_archive, &later).unwrap();
    let decoded =
        AvailabilityHistoryRecord::decode_for_block(first.block_id(), &twice, rules).unwrap();
    assert_eq!(decoded.header(), first.header());
    assert_eq!(decoded.body(), first.body());

    let once = AvailabilityHistoryRecord::decrement_encoded(&twice)
        .unwrap()
        .expect("one archive reference remains");
    assert!(
        AvailabilityHistoryRecord::decrement_encoded(&once)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_registered_block_keeps_only_its_count() {
    let profile = crate::rocks::epoch_snapshot_tests::profile();
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        Hash384([41; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([42; 40]).unwrap(),
        [43; 32],
        [44; 32],
    )
    .unwrap();
    let work = available_work(&profile, &header, &body, 1);
    let full = AvailabilityHistoryRecord::increment_encoded(
        &AvailabilityHistoryRecord::new(&work).encode(),
        &work,
    )
    .unwrap();

    let mut other = body.encode();
    other.push(0);
    assert_eq!(
        AvailabilityHistoryRecord::retained_reference(&full, &header.encode(), &other).unwrap(),
        None,
        "a record of other bytes stays as it is"
    );
    let counted =
        AvailabilityHistoryRecord::retained_reference(&full, &header.encode(), &body.encode())
            .unwrap()
            .expect("the record holds exactly the retained work");
    assert_eq!(counted.len(), AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES);
    assert!(AvailabilityHistoryRecord::is_retained_reference(&counted).unwrap());
    assert!(!AvailabilityHistoryRecord::is_retained_reference(&full).unwrap());
    assert_eq!(
        AvailabilityHistoryRecord::retained_reference(&counted, &header.encode(), &body.encode())
            .unwrap(),
        None
    );
    AvailabilityHistoryRecord::validate_encoded(work.block_id(), &counted, rules).unwrap();
    AvailabilityHistoryRecord::validate_encoded(work.block_id(), &full, rules).unwrap();
    assert!(
        AvailabilityHistoryRecord::decode_for_block(work.block_id(), &counted, rules).is_err(),
        "the count-only form has no work to decode"
    );

    let three = AvailabilityHistoryRecord::add_reference(&counted).unwrap();
    assert!(AvailabilityHistoryRecord::is_retained_reference(&three).unwrap());
    let one = AvailabilityHistoryRecord::release_encoded(&three, 2)
        .unwrap()
        .expect("one reference remains");
    assert!(AvailabilityHistoryRecord::is_retained_reference(&one).unwrap());
    assert!(
        AvailabilityHistoryRecord::release_encoded(&one, 1)
            .unwrap()
            .is_none()
    );
}

fn available_work(
    profile: &tenrai_traidag::ConsensusProfile,
    header: &WorkHeader,
    body: &WorkBody,
    available_at_height: u64,
) -> AvailableWorkRecord {
    let mut bytes = [0_u8; tenrai_traidag::AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[96..104].copy_from_slice(&0_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[152..160].copy_from_slice(&0_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[168..176].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[176..180].copy_from_slice(&0_u32.to_be_bytes());
    bytes[180..188].copy_from_slice(&available_at_height.to_be_bytes());
    AvailableWorkRecord::new(
        AvailabilityQueueEntry::from_bytes(&bytes).unwrap(),
        header.clone(),
        body.clone(),
        (*profile).into(),
    )
    .unwrap()
}
