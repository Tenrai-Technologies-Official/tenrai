use super::{
    MAX_VALIDATOR_OUTBOX_PAGE, ProposalIntentSlot, SignerSafetyStoreError, TraiDagStore,
    ValidatorJournalError, ValidatorOutboundClass, ValidatorOutboundMessage,
    validator_certificate_outbound_id, validator_handoff_certificate_outbound_id,
    validator_handoff_vote_outbound_id, validator_proposal_outbound_id, validator_vote_outbound_id,
};
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{HandoffDescriptor, ProposalBody, RoundContext, VoteBody, VotePhase};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

fn proposal_body(height: u64, view: u64, candidate: u8) -> ProposalBody {
    ProposalBody::new(
        identity().chain_id(),
        1,
        hash(4),
        height,
        view,
        hash(candidate),
        None,
        Hash384::ZERO,
    )
    .unwrap()
}

fn proposal_message(
    proposer_index: u32,
    body: ProposalBody,
    payload: &[u8],
) -> ValidatorOutboundMessage {
    ValidatorOutboundMessage::new(
        ValidatorOutboundClass::Proposal,
        identity().chain_id(),
        body.height(),
        body.view(),
        validator_proposal_outbound_id(proposer_index, body),
        payload.to_vec(),
    )
    .unwrap()
}

fn vote_message(signer_index: u32, body: VoteBody, payload: &[u8]) -> ValidatorOutboundMessage {
    ValidatorOutboundMessage::new(
        ValidatorOutboundClass::Vote,
        identity().chain_id(),
        body.height(),
        body.view(),
        validator_vote_outbound_id(signer_index, body),
        payload.to_vec(),
    )
    .unwrap()
}

fn certificate_message(body: VoteBody, payload: &[u8]) -> ValidatorOutboundMessage {
    ValidatorOutboundMessage::new(
        ValidatorOutboundClass::Certificate,
        identity().chain_id(),
        body.height(),
        body.view(),
        validator_certificate_outbound_id(body),
        payload.to_vec(),
    )
    .unwrap()
}

fn handoff_descriptor(last_old_cut: u8) -> HandoffDescriptor {
    HandoffDescriptor::new(
        identity().chain_id(),
        1,
        0,
        1,
        40,
        hash(last_old_cut),
        hash(50),
        hash(51),
        hash(52),
        hash(53),
        identity().params_hash(),
    )
    .unwrap()
}

fn handoff_vote_message(
    signer_index: u32,
    body: VoteBody,
    payload: &[u8],
) -> ValidatorOutboundMessage {
    ValidatorOutboundMessage::new(
        ValidatorOutboundClass::HandoffVote,
        identity().chain_id(),
        body.height(),
        body.view(),
        validator_handoff_vote_outbound_id(signer_index, body),
        payload.to_vec(),
    )
    .unwrap()
}

fn handoff_certificate_message(
    descriptor: HandoffDescriptor,
    payload: &[u8],
) -> ValidatorOutboundMessage {
    ValidatorOutboundMessage::new(
        ValidatorOutboundClass::HandoffCertificate,
        identity().chain_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        validator_handoff_certificate_outbound_id(descriptor),
        payload.to_vec(),
    )
    .unwrap()
}

fn handoff_signer() -> Hash384 {
    hash(90)
}

#[test]
fn current_height_handoff_records_survive_view_pruning_and_reopen_until_finalization() {
    let path = test_directory("validator-journal-handoff-retention");
    let descriptor = handoff_descriptor(41);
    let height = descriptor.first_incoming_height().unwrap();
    let body = VoteBody::new(
        identity().chain_id(),
        1,
        descriptor.incoming_validator_set_id(),
        height,
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_handoff_vote(handoff_signer(), body).unwrap();
    let vote = store
        .record_local_handoff_vote(
            handoff_signer(),
            3,
            body,
            handoff_vote_message(3, body, b"exact-handoff-vote"),
        )
        .unwrap();
    let certificate = store
        .record_handoff_certificate(
            descriptor,
            handoff_certificate_message(descriptor, b"exact-handoff-certificate"),
        )
        .unwrap();
    let proposal = proposal_body(height, 0, 31);
    store.reserve_proposal_body(0, proposal).unwrap();
    store
        .record_local_proposal(
            0,
            proposal,
            proposal_message(0, proposal, b"ordinary-proposal"),
        )
        .unwrap();
    assert_eq!(
        store
            .prune_validator_outbound_before_view(height, 500, 8)
            .unwrap(),
        1
    );
    store.sync_logged().unwrap();
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(store.validator_outbox(8).unwrap(), vec![vote, certificate]);
    assert_eq!(
        store
            .prune_validator_outbound_before(height + 1, 8)
            .unwrap(),
        2
    );
    assert!(store.validator_outbox(8).unwrap().is_empty());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn proposal_intent_is_idempotent_and_refuses_conflicts() {
    let path = test_directory("validator-journal-proposal-intent");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let first = proposal_body(7, 8, 9);
    let slot = ProposalIntentSlot::new(1, hash(4), 7, 8);
    store.reserve_proposal_body(3, first).unwrap();
    assert_eq!(store.proposal_intent(3, slot).unwrap(), Some(first));
    store.reserve_proposal_body(3, first).unwrap();
    assert!(matches!(
        store.reserve_proposal_body(3, proposal_body(7, 8, 10)),
        Err(ValidatorJournalError::ProposalEquivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn proposal_intent_survives_restart() {
    let path = test_directory("validator-journal-proposal-restart");
    let first = proposal_body(11, 12, 13);
    let slot = ProposalIntentSlot::new(1, hash(4), 11, 12);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_proposal_body(2, first).unwrap();
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(store.proposal_intent(2, slot).unwrap(), Some(first));
    store.reserve_proposal_body(2, first).unwrap();
    assert!(matches!(
        store.reserve_proposal_body(2, proposal_body(11, 12, 14)),
        Err(ValidatorJournalError::ProposalEquivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_view_checkpoint_bounds_current_height_proposal_reservations() {
    let path = test_directory("validator-journal-proposal-prune");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let completed = proposal_body(12, 4, 13);
    let current = proposal_body(12, 5, 14);
    let context = RoundContext::new(identity().chain_id(), 1, 12);
    store.reserve_proposal_body(3, completed).unwrap();
    store.reserve_proposal_body(3, current).unwrap();

    assert_eq!(
        store
            .prune_proposal_intents_before_view(3, context, hash(4), 5, 8)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .proposal_intent(3, ProposalIntentSlot::new(1, hash(4), 12, 4))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .proposal_intent(3, ProposalIntentSlot::new(1, hash(4), 12, 5))
            .unwrap(),
        Some(current)
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn outbox_retries_after_restart_and_prunes_by_finality() {
    let path = test_directory("validator-journal-outbox");
    let first_body = proposal_body(20, 0, 21);
    let second_body = proposal_body(21, 0, 22);
    let first = proposal_message(0, first_body, b"proposal-envelope-a");
    let retry = proposal_message(0, first_body, b"proposal-envelope-b");

    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.reserve_proposal_body(0, first_body).unwrap();
    let first_entry = store.record_local_proposal(0, first_body, first).unwrap();
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(
        store.record_local_proposal(0, first_body, retry).unwrap(),
        first_entry
    );
    assert_eq!(
        store.validator_outbox(2).unwrap(),
        vec![first_entry.clone()]
    );
    store.reserve_proposal_body(0, second_body).unwrap();
    let second_entry = store
        .record_local_proposal(
            0,
            second_body,
            proposal_message(0, second_body, b"proposal-envelope-c"),
        )
        .unwrap();
    let certificate_body = VoteBody::new(
        identity().chain_id(),
        1,
        hash(4),
        22,
        1,
        VotePhase::Precommit,
        hash(23),
    );
    let certificate_entry = store
        .record_certified_outbound(
            certificate_body,
            certificate_message(certificate_body, b"certificate-envelope"),
        )
        .unwrap();
    assert_eq!(
        store.validator_outbound_for_height(20, 1).unwrap(),
        vec![first_entry]
    );
    assert_eq!(store.prune_validator_outbound_before(21, 2).unwrap(), 1);
    assert_eq!(
        store.validator_outbox(2).unwrap(),
        vec![second_entry, certificate_entry]
    );
    assert!(matches!(
        store.validator_outbox(MAX_VALIDATOR_OUTBOX_PAGE + 1),
        Err(ValidatorJournalError::PageLimit)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn current_height_pruning_keeps_a_certificate_after_its_view_window_moves() {
    let path = test_directory("validator-journal-certificate-retention");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let proposal_body = proposal_body(28, 0, 29);
    store.reserve_proposal_body(0, proposal_body).unwrap();
    store
        .record_local_proposal(
            0,
            proposal_body,
            proposal_message(0, proposal_body, b"proposal-envelope"),
        )
        .unwrap();
    let certificate_body = VoteBody::new(
        identity().chain_id(),
        1,
        hash(4),
        28,
        0,
        VotePhase::Precommit,
        hash(29),
    );
    let certificate = store
        .record_certified_outbound(
            certificate_body,
            certificate_message(certificate_body, b"certificate-envelope"),
        )
        .unwrap();

    assert_eq!(
        store
            .prune_validator_outbound_before_view(28, 1, 8)
            .unwrap(),
        1
    );
    assert_eq!(store.validator_outbox(8).unwrap(), vec![certificate]);

    drop(store);
    remove_test_directory(path);
}

#[test]
fn full_height_outbox_recovery_does_not_stop_at_one_page() {
    let path = test_directory("validator-journal-full-height");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    const HEIGHT: u64 = 27;
    for view in 0..=MAX_VALIDATOR_OUTBOX_PAGE {
        let body = proposal_body(
            HEIGHT,
            u64::try_from(view).unwrap(),
            u8::try_from(view + 1).unwrap(),
        );
        store.reserve_proposal_body(0, body).unwrap();
        store
            .record_local_proposal(0, body, proposal_message(0, body, b"proposal-envelope"))
            .unwrap();
    }
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();

    assert_eq!(
        store
            .validator_outbound_for_height(HEIGHT, MAX_VALIDATOR_OUTBOX_PAGE)
            .unwrap()
            .len(),
        MAX_VALIDATOR_OUTBOX_PAGE
    );
    let all = store.validator_outbound_for_height_all(HEIGHT).unwrap();
    assert_eq!(all.len(), MAX_VALIDATOR_OUTBOX_PAGE + 1);
    assert_eq!(all.first().unwrap().sequence(), 0);
    assert_eq!(
        all.last().unwrap().sequence(),
        u64::try_from(MAX_VALIDATOR_OUTBOX_PAGE).unwrap()
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn local_envelopes_require_their_durable_reservations() {
    let path = test_directory("validator-journal-reservation-order");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let proposal = proposal_body(40, 0, 41);
    let proposal_message = proposal_message(5, proposal, b"proposal-envelope");
    assert!(matches!(
        store.record_local_proposal(5, proposal, proposal_message.clone()),
        Err(ValidatorJournalError::ProposalIntentMissing)
    ));
    store.reserve_proposal_body(5, proposal).unwrap();
    store
        .record_local_proposal(5, proposal, proposal_message)
        .unwrap();

    let vote = VoteBody::new(
        identity().chain_id(),
        1,
        hash(4),
        41,
        0,
        VotePhase::Prevote,
        hash(42),
    );
    let vote_message = vote_message(5, vote, b"vote-envelope");
    assert!(matches!(
        store.record_local_vote(5, vote, vote_message.clone()),
        Err(ValidatorJournalError::SignerSafety(
            SignerSafetyStoreError::Missing
        ))
    ));
    store.reserve_vote_body(5, vote).unwrap();
    store.record_local_vote(5, vote, vote_message).unwrap();
    drop(store);
    remove_test_directory(path);
}

#[test]
fn vote_outbox_uses_the_body_id_not_the_randomized_signature_bytes() {
    let path = test_directory("validator-journal-vote-dedup");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let first = VoteBody::new(
        identity().chain_id(),
        1,
        hash(4),
        30,
        2,
        VotePhase::Prevote,
        hash(31),
    );
    store.reserve_vote_body(4, first).unwrap();
    let entry = store
        .record_local_vote(4, first, vote_message(4, first, b"vote-signature-a"))
        .unwrap();
    assert_eq!(
        store
            .record_local_vote(4, first, vote_message(4, first, b"vote-signature-b"))
            .unwrap(),
        entry
    );
    let conflicting = VoteBody::new(
        identity().chain_id(),
        1,
        hash(4),
        30,
        2,
        VotePhase::Prevote,
        hash(32),
    );
    assert!(matches!(
        store.reserve_vote_body(4, conflicting),
        Err(SignerSafetyStoreError::Equivocation)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn handoff_vote_intents_and_outbox_survive_restart_without_equivocation() {
    let path = test_directory("validator-journal-handoff-restart");
    let descriptor = handoff_descriptor(53);
    let vote = VoteBody::new(
        identity().chain_id(),
        1,
        descriptor.incoming_validator_set_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        VotePhase::Handoff,
        descriptor.digest(),
    );
    let store = TraiDagStore::open(&path, identity()).unwrap();

    assert!(matches!(
        store.record_local_handoff_vote(
            handoff_signer(),
            3,
            vote,
            handoff_vote_message(3, vote, b"handoff-vote"),
        ),
        Err(ValidatorJournalError::HandoffVoteIntentMissing)
    ));
    store.reserve_handoff_vote(handoff_signer(), vote).unwrap();
    let handoff_vote = store
        .record_local_handoff_vote(
            handoff_signer(),
            3,
            vote,
            handoff_vote_message(3, vote, b"handoff-vote"),
        )
        .unwrap();
    let certificate = store
        .record_handoff_certificate(
            descriptor,
            handoff_certificate_message(descriptor, b"handoff-certificate"),
        )
        .unwrap();
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    let forked_descriptor = HandoffDescriptor::new(
        identity().chain_id(),
        1,
        0,
        1,
        descriptor.last_old_height(),
        hash(54),
        descriptor.queue_root(),
        descriptor.availability_queue_root(),
        descriptor.outgoing_validator_set_id(),
        hash(56),
        identity().params_hash(),
    )
    .unwrap();
    let conflicting_vote = VoteBody::new(
        identity().chain_id(),
        1,
        forked_descriptor.incoming_validator_set_id(),
        descriptor.first_incoming_height().unwrap(),
        0,
        VotePhase::Handoff,
        forked_descriptor.digest(),
    );
    assert!(matches!(
        store.reserve_handoff_vote(handoff_signer(), conflicting_vote),
        Err(ValidatorJournalError::HandoffVoteEquivocation)
    ));
    assert!(matches!(
        store.record_local_handoff_vote(
            handoff_signer(),
            8,
            conflicting_vote,
            handoff_vote_message(8, conflicting_vote, b"rebound-handoff-vote"),
        ),
        Err(ValidatorJournalError::HandoffVoteEquivocation)
    ));
    assert_eq!(
        store.validator_outbox(8).unwrap(),
        vec![handoff_vote, certificate]
    );

    drop(store);
    remove_test_directory(path);
}
