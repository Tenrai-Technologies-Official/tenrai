use super::*;

pub(super) fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

pub(super) fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

pub(super) fn rules() -> RuleSetId {
    RuleSetId {
        protocol_version: 7,
        params_hash: identity().params_hash(),
    }
}

pub(super) fn outcome_at(
    marker: u8,
    target_height: u64,
    state_root: Hash384,
    queue_root: Hash384,
) -> AvailabilityOutcome {
    let predecessor_height = target_height
        .checked_sub(1)
        .expect("test availability target is nonzero");
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(marker).as_bytes());
    bytes[48..96].copy_from_slice(hash(marker.wrapping_add(10)).as_bytes());
    bytes[96..104].copy_from_slice(&9_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(marker.wrapping_add(20)).as_bytes());
    bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&1_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&1_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    let descriptor = AvailabilityDescriptor::from_bytes(&bytes).unwrap();
    AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            identity().chain_id(),
            7,
            identity().params_hash(),
            predecessor_height,
            hash(5),
            state_root,
            queue_root,
            hash(4),
            target_height,
        ),
        vec![descriptor],
        AvailabilityBatchLimits {
            max_entries: 4,
            max_encoded_bytes: 4,
            max_logical_mass: 4,
            max_authorizations: 4,
        },
    )
    .unwrap()
}

pub(super) fn vote_body(
    outcome: &AvailabilityOutcome,
    view: u64,
    phase: AvailabilityVotePhase,
) -> AvailabilityVoteBody {
    let context = outcome.context();
    AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        context.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        context.target_height(),
        view,
        phase,
        outcome.id(),
    )
}

pub(super) fn vote_slot(
    outcome: &AvailabilityOutcome,
    body: AvailabilityVoteBody,
) -> AvailabilityVoteIntentSlot {
    AvailabilityVoteIntentSlot::from_outcome(outcome, body).unwrap()
}

fn proposal_slot(marker: u8, target_height: u64, view: u64) -> AvailabilityProposalIntentSlot {
    AvailabilityProposalIntentSlot::new(
        identity().chain_id(),
        7,
        identity().params_hash(),
        hash(marker),
        target_height
            .checked_sub(1)
            .expect("test availability target is nonzero"),
        hash(marker.wrapping_add(1)),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        target_height,
        view,
    )
}

pub(super) fn reopen(path: &Path) -> TraiDagStore {
    TraiDagStore::open(path, identity()).unwrap()
}

fn proposal_journal_key(store: &TraiDagStore, target_height: u64) -> Vec<u8> {
    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    let target = target_height.to_be_bytes();
    for entry in store.db.iterator_cf(&column, rocksdb::IteratorMode::Start) {
        let (key, _) = entry.unwrap();
        if key.get(..target.len()) == Some(target.as_slice()) && key.get(8).copied() == Some(b'P') {
            return key.to_vec();
        }
    }
    panic!("reserved proposal record")
}

#[test]
fn pruning_keeps_recent_and_unfinalized_vote_and_proposal_intents() {
    let path = test_directory("availability-signer-safety-retention");
    let store = reopen(&path);

    let old_outcome = outcome_at(7, 8, hash(6), hash(7));
    let old_vote = vote_body(&old_outcome, 2, AvailabilityVotePhase::Precommit);
    let old_vote_slot = vote_slot(&old_outcome, old_vote);
    let recent_outcome = outcome_at(8, 9, hash(8), hash(9));
    let recent_vote = vote_body(&recent_outcome, 2, AvailabilityVotePhase::Precommit);
    let recent_vote_slot = vote_slot(&recent_outcome, recent_vote);
    let retained_outcome = outcome_at(9, 10, hash(10), hash(11));
    let retained_vote = vote_body(&retained_outcome, 2, AvailabilityVotePhase::Precommit);
    let retained_vote_slot = vote_slot(&retained_outcome, retained_vote);
    let future_outcome = outcome_at(10, 13, hash(12), hash(13));
    let future_vote = vote_body(&future_outcome, 2, AvailabilityVotePhase::Precommit);
    let future_vote_slot = vote_slot(&future_outcome, future_vote);

    let old_proposal_slot = proposal_slot(20, 8, 2);
    let recent_proposal_slot = proposal_slot(21, 9, 2);
    let retained_proposal_slot = proposal_slot(22, 10, 2);
    let future_proposal_slot = proposal_slot(23, 13, 2);
    let old_signer = 0x50_00_00_01;

    store
        .reserve_availability_vote(rules(), old_signer, &old_outcome, old_vote)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &recent_outcome, recent_vote)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &retained_outcome, retained_vote)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &future_outcome, future_vote)
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, old_proposal_slot, b"old")
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, recent_proposal_slot, b"recent")
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, retained_proposal_slot, b"retained")
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, future_proposal_slot, b"future")
        .unwrap();

    assert_eq!(store.prune_availability_signer_safety(12, 10).unwrap(), 4);
    assert_eq!(
        store
            .availability_vote_intent(rules(), old_signer, old_vote_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, recent_vote_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, old_proposal_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, recent_proposal_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, retained_vote_slot)
            .unwrap(),
        Some(retained_vote)
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, future_vote_slot)
            .unwrap(),
        Some(future_vote)
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, retained_proposal_slot)
            .unwrap()
            .as_ref()
            .map(AvailabilityProposalIntent::payload),
        Some(b"retained".as_slice())
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, future_proposal_slot)
            .unwrap()
            .as_ref()
            .map(AvailabilityProposalIntent::payload),
        Some(b"future".as_slice())
    );
    drop(store);

    let store = reopen(&path);
    assert_eq!(
        store
            .availability_vote_intent(rules(), old_signer, old_vote_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, old_proposal_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, retained_vote_slot)
            .unwrap(),
        Some(retained_vote)
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, retained_proposal_slot)
            .unwrap()
            .as_ref()
            .map(AvailabilityProposalIntent::payload),
        Some(b"retained".as_slice())
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_first_proposal_reservation_initializes_the_shared_journal_layout() {
    let path = test_directory("availability-signer-safety-proposal-first");
    let store = reopen(&path);
    let proposal = proposal_slot(20, 8, 2);
    let outcome = outcome_at(7, 9, hash(6), hash(7));
    let vote = vote_body(&outcome, 2, AvailabilityVotePhase::Precommit);

    store
        .reserve_availability_proposal(rules(), 1, proposal, b"proposal")
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &outcome, vote)
        .unwrap();
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, vote_slot(&outcome, vote))
            .unwrap(),
        Some(vote)
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn pruning_never_advances_past_the_finalized_target() {
    let path = test_directory("availability-signer-safety-finalization-floor");
    let store = reopen(&path);
    let finalized_outcome = outcome_at(7, 8, hash(6), hash(7));
    let finalized_vote = vote_body(&finalized_outcome, 2, AvailabilityVotePhase::Precommit);
    let finalized_slot = vote_slot(&finalized_outcome, finalized_vote);
    let later_outcome = outcome_at(8, 9, hash(8), hash(9));
    let later_vote = vote_body(&later_outcome, 2, AvailabilityVotePhase::Precommit);
    let later_slot = vote_slot(&later_outcome, later_vote);
    let later_proposal_slot = proposal_slot(20, 9, 2);

    store
        .reserve_availability_vote(rules(), 1, &finalized_outcome, finalized_vote)
        .unwrap();
    store
        .reserve_availability_vote(rules(), 1, &later_outcome, later_vote)
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, later_proposal_slot, b"later")
        .unwrap();

    assert_eq!(store.prune_availability_signer_safety(8, 10).unwrap(), 1);
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, finalized_slot)
            .unwrap(),
        None
    );
    assert_eq!(store.prune_availability_signer_safety(8, 10).unwrap(), 0);
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, later_slot)
            .unwrap(),
        Some(later_vote)
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, later_proposal_slot)
            .unwrap()
            .as_ref()
            .map(AvailabilityProposalIntent::payload),
        Some(b"later".as_slice())
    );

    assert_eq!(store.prune_availability_signer_safety(9, 10).unwrap(), 2);
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, later_slot)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .availability_proposal_intent(rules(), 1, later_proposal_slot)
            .unwrap(),
        None
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn pruning_is_bounded_and_can_be_repeated() {
    let path = test_directory("availability-signer-safety-prune-bound");
    let store = reopen(&path);
    let records = u64::try_from(MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS + 1).unwrap();
    for target_height in 1..=records {
        let outcome = outcome_at(7, target_height, hash(6), hash(7));
        let body = vote_body(&outcome, 2, AvailabilityVotePhase::Precommit);
        store
            .reserve_availability_vote(rules(), 1, &outcome, body)
            .unwrap();
    }

    assert_eq!(
        store
            .prune_availability_signer_safety(u64::MAX, u64::MAX)
            .unwrap(),
        MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS
    );
    assert_eq!(
        store
            .prune_availability_signer_safety(u64::MAX, u64::MAX)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .prune_availability_signer_safety(u64::MAX, u64::MAX)
            .unwrap(),
        0
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn malformed_proposal_shaped_key_aborts_pruning_without_partial_deletion() {
    let path = test_directory("availability-signer-safety-prune-malformed-proposal");
    let store = reopen(&path);
    let retained_outcome = outcome_at(7, 8, hash(6), hash(7));
    let retained_vote = vote_body(&retained_outcome, 2, AvailabilityVotePhase::Precommit);
    let retained_slot = vote_slot(&retained_outcome, retained_vote);
    store
        .reserve_availability_vote(rules(), 1, &retained_outcome, retained_vote)
        .unwrap();

    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    let mut malformed_proposal_key = 9_u64.to_be_bytes().to_vec();
    malformed_proposal_key.push(b'P');
    store
        .db
        .put_cf(&column, malformed_proposal_key, [1])
        .unwrap();

    assert!(matches!(
        store.prune_availability_signer_safety(20, 20),
        Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent)
    ));
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, retained_slot)
            .unwrap(),
        Some(retained_vote)
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn pruning_stops_before_a_malformed_retained_entry() {
    let path = test_directory("availability-signer-safety-prune-target-boundary");
    let store = reopen(&path);
    let old_outcome = outcome_at(7, 8, hash(6), hash(7));
    let old_vote = vote_body(&old_outcome, 2, AvailabilityVotePhase::Precommit);
    let old_slot = vote_slot(&old_outcome, old_vote);
    let retained_proposal = proposal_slot(20, 10, 2);
    store
        .reserve_availability_vote(rules(), 1, &old_outcome, old_vote)
        .unwrap();
    store
        .reserve_availability_proposal(rules(), 1, retained_proposal, b"retained")
        .unwrap();

    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    let proposal_key = proposal_journal_key(&store, 10);
    store.db.put_cf(&column, proposal_key, [1]).unwrap();

    assert_eq!(store.prune_availability_signer_safety(8, 10).unwrap(), 1);
    assert_eq!(
        store
            .availability_vote_intent(rules(), 1, old_slot)
            .unwrap(),
        None
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_unmarked_existing_journal_fails_closed() {
    let path = test_directory("availability-signer-safety-unmarked-layout");
    let store = reopen(&path);
    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    store.db.put_cf(&column, b"unmarked", b"entry").unwrap();
    let outcome = outcome_at(7, 8, hash(6), hash(7));
    let vote = vote_body(&outcome, 2, AvailabilityVotePhase::Precommit);

    assert!(matches!(
        store.reserve_availability_vote(rules(), 1, &outcome, vote),
        Err(AvailabilitySignerSafetyStoreError::UnsupportedJournalLayout)
    ));
    assert!(matches!(
        store.availability_vote_intent(rules(), 1, vote_slot(&outcome, vote)),
        Err(AvailabilitySignerSafetyStoreError::UnsupportedJournalLayout)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}

pub(super) fn checkpoint(
    store: &TraiDagStore,
    context: AvailabilityOutcomeContext,
    view: u64,
    locked: Option<u64>,
    valid: Option<u64>,
) {
    store
        .store_round_recovery(
            1,
            &RoundRecoveryState::new(
                RoundContext::new(
                    context.chain_id(),
                    context.protocol_version(),
                    context.target_height(),
                ),
                context.validator_set_id(),
                view,
                Vec::new(),
                Vec::new(),
                locked.map(|view| LockedValue::new(hash(90), view)),
                valid.map(|view| ValidValue::new(hash(91), view)),
            ),
        )
        .unwrap();
}

pub(super) fn journal_size(store: &TraiDagStore) -> (usize, usize) {
    let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY).unwrap();
    store
        .db
        .iterator_cf(&column, rocksdb::IteratorMode::Start)
        .map(|entry| {
            let (key, value) = entry.unwrap();
            (1, key.len() + value.len())
        })
        .fold((0, 0), |(count, bytes), (one, size)| {
            (count + one, bytes + size)
        })
}
