use super::*;
use crate::MAX_CUT_REGISTRATION_ENTRIES;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    AvailabilityAnchors, AvailabilityBatchLimits, AvailabilityQueue, AvailabilitySelectionContext,
    AvailabilityTransition, CutCommitment, DaaControllerState, KeyRegistry, ParentSet,
    RegistrationBatch, StateCommitment, ValueRoot, pos::PendingExitQueue,
};

fn rules() -> ExecutionRules {
    crate::rocks::epoch_snapshot_tests::profile().execution_rules()
}

fn schedule() -> RuleSchedule {
    crate::rocks::epoch_snapshot_tests::profile().into()
}

fn work() -> (AvailabilityQueueEntry, WorkHeader, WorkBody) {
    let rules = rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        Hash384([2; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([3; 40]).unwrap(),
        [4; 32],
        [5; 32],
    )
    .unwrap();
    (entry(&header, 7, 8), header, body)
}

fn entry(
    header: &WorkHeader,
    anchor_height: u64,
    available_at_height: u64,
) -> AvailabilityQueueEntry {
    let mut bytes = [0; AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[96..104].copy_from_slice(&anchor_height.to_be_bytes());
    bytes[104..152].copy_from_slice(Hash384([6; 48]).as_bytes());
    bytes[152..160].copy_from_slice(&0_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[168..176].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[176..180].copy_from_slice(&0_u32.to_be_bytes());
    bytes[180..188].copy_from_slice(&available_at_height.to_be_bytes());
    AvailabilityQueueEntry::from_bytes(&bytes).unwrap()
}

fn limits() -> CutAvailabilityRecordLimits {
    CutAvailabilityRecordLimits::new(8, 8, 8).unwrap()
}

fn candidate() -> (DecodedFinalizedHeadRecord, CutCandidate) {
    let state = StateCommitment::new(
        1,
        8,
        ValueRoot::new(Hash384([1; 48]), 9),
        Hash384([2; 48]),
        AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        KeyRegistry::empty().root(),
        Hash384([5; 48]),
        PendingExitQueue::empty().root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            Hash384([14; 48]),
            1,
            8,
            8,
            Hash384([15; 48]),
            Hash384([16; 48]),
            Hash384([17; 48]),
            state.root(),
            Hash384([18; 48]),
            Hash384([13; 48]),
            Hash384([19; 48]),
            Hash384([20; 48]),
            Hash384([21; 48]),
            tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
    let finalized =
        FinalizedHead::decode_record(&FinalizedHead::from_candidate(candidate).encode()).unwrap();
    (finalized, candidate)
}

fn transition_candidate(
    profile: tenrai_traidag::ConsensusProfile,
) -> (DecodedFinalizedHeadRecord, CutCandidate) {
    let previous_cut_id = Hash384([15; 48]);
    let registration_root = RegistrationBatch::build(
        8,
        previous_cut_id,
        Vec::new(),
        profile.admission().registration_limits(),
    )
    .unwrap()
    .root()
    .unwrap();
    let state = StateCommitment::new(
        1,
        8,
        ValueRoot::new(Hash384([1; 48]), 9),
        Hash384([2; 48]),
        AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        KeyRegistry::empty().root(),
        Hash384([5; 48]),
        PendingExitQueue::empty().root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            Hash384([14; 48]),
            1,
            8,
            8,
            previous_cut_id,
            Hash384([16; 48]),
            registration_root,
            state.root(),
            Hash384([18; 48]),
            Hash384([13; 48]),
            Hash384([19; 48]),
            Hash384([20; 48]),
            Hash384([21; 48]),
            tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
    let finalized =
        FinalizedHead::decode_record(&FinalizedHead::from_candidate(candidate).encode()).unwrap();
    (finalized, candidate)
}

fn empty_transition(profile: tenrai_traidag::ConsensusProfile) -> AvailabilityTransition {
    let daa = DaaControllerState::new(
        profile.daa(),
        profile.admission(),
        profile.controller_segment_id(),
        7,
    )
    .unwrap();
    let availability = profile.availability_queue_limits();
    let anchors = AvailabilityAnchors::new(Vec::new()).unwrap();
    AvailabilityTransition::from_entries(
        &AvailabilityQueue::default(),
        AvailabilitySelectionContext {
            height: 8,
            previous_cut_id: Hash384([15; 48]),
            anchors: &anchors,
            daa: &daa,
            retained_queue: &[],
            registration_limits: profile.admission().registration_limits(),
            queue_limits: profile.queue_limits(),
        },
        Vec::new(),
        availability,
        AvailabilityBatchLimits {
            max_entries: availability.max_entries,
            max_encoded_bytes: availability.max_encoded_bytes,
            max_logical_mass: availability.max_logical_mass,
            max_authorizations: availability.max_authorizations,
        },
    )
    .unwrap()
}

#[test]
fn available_work_round_trips_and_binds_its_storage_key() {
    let (entry, header, body) = work();
    let record = AvailableWorkRecord::new(entry, header.clone(), body, schedule()).unwrap();
    let encoded = record.encode();

    assert_eq!(encoded.len(), record.encoded_len());
    assert_eq!(
        AvailableWorkRecord::decode_for_block(header.block_id(), &encoded, schedule()),
        Ok(record.clone())
    );
    assert_eq!(
        AvailableWorkRecord::decode_for_block(Hash384([99; 48]), &encoded, schedule()),
        Err(AvailableWorkRecordError::BlockIdMismatch)
    );
}

#[test]
fn available_work_rejects_a_descriptor_for_another_work_reference() {
    let (entry, header, body) = work();
    let record = AvailableWorkRecord::new(entry, header, body, schedule()).unwrap();
    let mut encoded = record.encode();
    encoded[2 + 48] ^= 1;

    assert_eq!(
        AvailableWorkRecord::decode(&encoded, schedule()),
        Err(AvailableWorkRecordError::EntryWorkReferenceMismatch)
    );
}

#[test]
fn available_work_rejects_trailing_bytes() {
    let (entry, header, body) = work();
    let record = AvailableWorkRecord::new(entry, header, body, schedule()).unwrap();
    let mut encoded = record.encode();
    encoded.push(0);

    assert_eq!(
        AvailableWorkRecord::decode(&encoded, schedule()),
        Err(AvailableWorkRecordError::WrongLength)
    );
}

#[test]
fn cut_availability_record_canonicalizes_identifier_sets_and_binds_the_cut() {
    let (finalized, candidate) = candidate();
    let predecessor = AvailabilityQueue::empty_root();
    let record = CutAvailabilityRecord::from_finalized_cut(
        finalized,
        candidate,
        predecessor,
        vec![Hash384([3; 48]), Hash384([1; 48])],
        vec![Hash384([5; 48])],
        vec![Hash384([7; 48])],
        limits(),
    )
    .unwrap();
    let encoded = record.encode();

    assert_eq!(
        record.admitted_block_ids(),
        &[Hash384([1; 48]), Hash384([3; 48])]
    );
    assert_eq!(
        CutAvailabilityRecord::decode_for_finalized_cut(
            &encoded,
            finalized,
            candidate,
            predecessor,
            limits(),
        ),
        Ok(record)
    );
}

#[test]
fn cut_availability_record_rejects_noncanonical_and_overlapping_identifiers() {
    let (finalized, candidate) = candidate();
    let predecessor = AvailabilityQueue::empty_root();
    let record = CutAvailabilityRecord::from_finalized_cut(
        finalized,
        candidate,
        predecessor,
        vec![Hash384([1; 48]), Hash384([3; 48])],
        Vec::new(),
        Vec::new(),
        limits(),
    )
    .unwrap();
    let mut encoded = record.encode();
    let first = CUT_AVAILABILITY_RECORD_PREFIX_BYTES;
    let second = first + CUT_AVAILABILITY_RECORD_ID_BYTES;
    let left: [u8; CUT_AVAILABILITY_RECORD_ID_BYTES] = encoded[first..second].try_into().unwrap();
    let right: [u8; CUT_AVAILABILITY_RECORD_ID_BYTES] = encoded
        [second..second + CUT_AVAILABILITY_RECORD_ID_BYTES]
        .try_into()
        .unwrap();
    encoded[first..second].copy_from_slice(&right);
    encoded[second..second + CUT_AVAILABILITY_RECORD_ID_BYTES].copy_from_slice(&left);
    assert_eq!(
        CutAvailabilityRecord::decode(&encoded, limits()),
        Err(CutAvailabilityRecordError::NonCanonicalOrder)
    );

    assert!(
        CutAvailabilityRecord::from_finalized_cut(
            finalized,
            candidate,
            predecessor,
            vec![Hash384([1; 48])],
            vec![Hash384([1; 48])],
            Vec::new(),
            limits(),
        )
        .is_ok(),
        "a cut registers work it admits"
    );
    for (admitted, selected) in [
        (vec![Hash384([1; 48])], Vec::new()),
        (Vec::new(), vec![Hash384([1; 48])]),
    ] {
        assert_eq!(
            CutAvailabilityRecord::from_finalized_cut(
                finalized,
                candidate,
                predecessor,
                admitted,
                selected,
                vec![Hash384([1; 48])],
                limits(),
            ),
            Err(CutAvailabilityRecordError::DuplicateBlock)
        );
    }
}

#[test]
fn cut_availability_record_checks_active_limits_and_candidate_roots() {
    let (finalized, candidate) = candidate();
    let predecessor = AvailabilityQueue::empty_root();
    let record = CutAvailabilityRecord::from_finalized_cut(
        finalized,
        candidate,
        predecessor,
        vec![Hash384([1; 48])],
        Vec::new(),
        Vec::new(),
        limits(),
    )
    .unwrap();
    let encoded = record.encode();

    assert_eq!(
        CutAvailabilityRecord::decode(&encoded, CutAvailabilityRecordLimits::new(0, 8, 8).unwrap(),),
        Err(CutAvailabilityRecordError::AdmittedLimit)
    );

    let mut foreign_root = encoded;
    foreign_root[250] ^= 1;
    let decoded = CutAvailabilityRecord::decode(&foreign_root, limits()).unwrap();
    assert_eq!(
        decoded.require_finalized_cut(finalized, candidate, predecessor),
        Err(CutAvailabilityRecordError::FinalizedCutMismatch)
    );
}

#[test]
fn cut_availability_record_is_bound_to_the_reconstructed_transition() {
    let profile = crate::rocks::epoch_snapshot_tests::profile();
    let (finalized, candidate) = transition_candidate(profile);
    let transition = empty_transition(profile);
    let registration = CutRegistrationRecord::from_finalized_cut(
        finalized,
        candidate.commitment(),
        Vec::new(),
        profile.admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )
    .unwrap();
    let limits = CutAvailabilityRecordLimits::from_profile(profile).unwrap();
    let record = CutAvailabilityRecord::from_transition(
        finalized,
        candidate,
        AvailabilityQueue::empty_root(),
        &transition,
        &registration,
        limits,
    )
    .unwrap();

    assert!(
        record
            .require_transition(
                finalized,
                candidate,
                AvailabilityQueue::empty_root(),
                &transition,
                &registration,
                limits,
            )
            .is_ok()
    );

    let mut mismatched = record;
    mismatched.admitted_block_ids = vec![Hash384([99; 48])];
    assert_eq!(
        mismatched.require_transition(
            finalized,
            candidate,
            AvailabilityQueue::empty_root(),
            &transition,
            &registration,
            limits,
        ),
        Err(CutAvailabilityRecordError::TransitionMismatch)
    );
}
